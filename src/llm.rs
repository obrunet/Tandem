//! Client for OpenAI-compatible chat completions: LiteLLM, vLLM, OpenRouter, Ollama and others.

use std::{sync::LazyLock, time::Duration};

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::{Value, json};

use crate::config::{Embeddings, JsonMode, Llm, resolve_key};

static HTTP: LazyLock<reqwest::Client> = LazyLock::new(reqwest::Client::new);

pub struct Reply {
    /// The assistant message as it goes back into the history.
    pub message: Value,
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub truncated: bool,
}

pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Result<Value, String>,
}

async fn post(url: &str, key: Option<String>, body: &Value, seconds: u64) -> Result<Value> {
    let mut wait = Duration::from_secs(2);
    for attempt in 1.. {
        let mut request = HTTP.post(url).timeout(Duration::from_secs(seconds)).json(body);
        if let Some(key) = &key {
            request = request.bearer_auth(key);
        }
        let error = match request.send().await {
            Ok(response) => {
                let status = response.status();
                let text = response.text().await.context("reading the model's answer")?;
                if status.is_success() {
                    return serde_json::from_str(&text)
                        .with_context(|| format!("not JSON from {url}: {}", crate::driver::truncate(&text, 300)));
                }
                let error = format!("{status} from {url}: {}", crate::driver::truncate(&text, 600));
                if status.as_u16() != 429 && !status.is_server_error() {
                    bail!(error);
                }
                error
            }
            // Asking again after a timeout would double the load on a server that is too slow already.
            Err(e) if e.is_timeout() => bail!("no answer from {url} in {seconds}s (timeout_seconds)"),
            Err(e) => format!("cannot reach {url}: {:#}", anyhow::Error::from(e)),
        };
        if attempt == 4 {
            bail!(error);
        }
        eprintln!("{error}; retrying in {}s", wait.as_secs());
        tokio::time::sleep(wait).await;
        wait *= 3;
    }
    unreachable!()
}

impl Llm {
    fn body(&self, messages: &[Value]) -> Value {
        let mut body = json!({"model": self.model, "messages": messages, "max_tokens": self.max_tokens});
        if let Some(t) = self.temperature {
            body["temperature"] = t.into();
        }
        if let Some(effort) = &self.reasoning_effort {
            body["reasoning_effort"] = effort.clone().into();
        }
        for (k, v) in &self.extra_body {
            body[k] = v.clone();
        }
        body
    }

    pub async fn chat(&self, messages: &[Value], tools: Option<Value>) -> Result<Reply> {
        let mut body = self.body(messages);
        if let Some(tools) = tools {
            body["tools"] = tools;
        }
        self.send(body).await
    }

    async fn send(&self, body: Value) -> Result<Reply> {
        let url = format!("{}/chat/completions", self.base_url.trim_end_matches('/'));
        let key = resolve_key(&self.api_key, &self.api_key_env)?;
        let mut answer = post(&url, key, &body, self.timeout_seconds).await?;
        // OpenRouter reports upstream failures with status 200.
        if let Some(error) = answer.get("error").filter(|e| !e.is_null()) {
            bail!("the model server answered with an error: {error}");
        }
        let truncated = answer["choices"][0]["finish_reason"] == "length";
        let message = answer["choices"][0]["message"].take();
        if !message.is_object() {
            bail!("no message in the model's answer: {}", crate::driver::truncate(&answer.to_string(), 300));
        }
        let text = strip_thinking(message["content"].as_str().unwrap_or(""));
        let mut history = json!({"role": "assistant", "content": text});
        let mut tool_calls = vec![];
        if let Some(calls) = message["tool_calls"].as_array().filter(|c| !c.is_empty()) {
            history["tool_calls"] = calls.clone().into();
            for call in calls {
                let raw = &call["function"]["arguments"];
                tool_calls.push(ToolCall {
                    id: call["id"].as_str().unwrap_or("").into(),
                    name: call["function"]["name"].as_str().unwrap_or("").into(),
                    // Some servers send the object itself instead of its text.
                    arguments: match raw.as_str() {
                        Some(s) => serde_json::from_str(s).map_err(|e| e.to_string()),
                        None => Ok(raw.clone()),
                    },
                });
            }
        }
        Ok(Reply { message: history, text, tool_calls, truncated })
    }

    /// Asks for one JSON object of the given schema. A malformed answer gets one chance to be fixed.
    pub async fn json(&self, system: &str, prompt: &str, name: &str, schema: &Value) -> Result<(Value, String)> {
        let system =
            format!("{system}\n\nAnswer with one JSON object and nothing else, following this schema:\n{schema}");
        let mut messages =
            vec![json!({"role": "system", "content": system}), json!({"role": "user", "content": prompt})];
        for attempt in 0.. {
            let mut body = self.body(&messages);
            match self.json_mode {
                JsonMode::Schema => {
                    body["response_format"] =
                        json!({"type": "json_schema", "json_schema": {"name": name, "strict": true, "schema": schema}})
                }
                JsonMode::Object => body["response_format"] = json!({"type": "json_object"}),
                JsonMode::Prompt => {}
            }
            let reply = self.send(body).await?;
            let problem = match extract_json(&reply.text) {
                Ok(v) => match missing_keys(&v, schema) {
                    missing if missing.is_empty() => return Ok((v, reply.text)),
                    missing => format!("missing keys: {}", missing.join(", ")),
                },
                Err(_) if reply.truncated => {
                    bail!("the answer was cut off at max_tokens = {}; raise it in the config", self.max_tokens)
                }
                Err(e) => e.to_string(),
            };
            if attempt == 1 {
                bail!("the model did not produce the JSON asked for ({problem})");
            }
            messages.push(reply.message);
            messages.push(json!({"role": "user", "content":
                format!("That is not usable: {problem}. Send the corrected JSON object only.")}));
        }
        unreachable!()
    }
}

fn missing_keys(value: &Value, schema: &Value) -> Vec<String> {
    let required = schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str);
    required.filter(|k| value.get(k).is_none()).map(str::to_owned).collect()
}

/// Reasoning models served without a reasoning parser leave their thoughts in the text.
fn strip_thinking(text: &str) -> String {
    static THINK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<think(?:ing)?>.*?</think(?:ing)?>").unwrap());
    let text = THINK.replace_all(text, "");
    // Chat templates often open the tag in the prompt, so that only the closing one is generated.
    match text.rsplit_once("</think>") {
        Some((_, rest)) => rest.trim().to_string(),
        None => text.trim().to_string(),
    }
}

/// The first complete JSON object in the text, which may be fenced or surrounded by prose.
fn extract_json(text: &str) -> Result<Value> {
    let mut error = None;
    for (start, _) in text.match_indices('{') {
        match serde_json::Deserializer::from_str(&text[start..]).into_iter::<Value>().next() {
            Some(Ok(v)) => return Ok(v),
            Some(Err(e)) => drop(error.get_or_insert(e)),
            None => {}
        }
    }
    match error {
        Some(e) => bail!("invalid JSON: {e}"),
        None => bail!("no JSON object in the answer"),
    }
}

/// Python blocks of an answer, for models used without tool calling.
pub fn code_blocks(text: &str) -> Vec<String> {
    static BLOCK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)```python\s*\n(.*?)```").unwrap());
    BLOCK.captures_iter(text).map(|c| c[1].to_string()).collect()
}

pub async fn embed(settings: &Embeddings, texts: &[String]) -> Result<Vec<Vec<f32>>> {
    let url = format!("{}/embeddings", settings.base_url.trim_end_matches('/'));
    let key = resolve_key(&settings.api_key, &settings.api_key_env)?;
    let mut out = vec![];
    for batch in texts.chunks(32) {
        let answer = post(&url, key.clone(), &json!({"model": settings.model, "input": batch}), 120).await?;
        let rows = answer["data"].as_array().context("no embeddings in the answer")?;
        for row in rows {
            out.push(serde_json::from_value(row["embedding"].clone()).context("bad embedding")?);
        }
    }
    if out.len() != texts.len() {
        bail!("asked for {} embeddings, got {}", texts.len(), out.len());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_found_in_messy_answers() {
        for text in [
            r#"{"a": 1}"#,
            "Sure! Here:\n```json\n{\"a\": 1}\n```\nHope it helps {not json}",
            "use {braces} like so {\"a\": 1}",
        ] {
            assert_eq!(extract_json(text).unwrap(), json!({"a": 1}), "{text}");
        }
        assert!(extract_json("nothing").is_err());
        assert!(extract_json("{\"a\": ").is_err());
    }

    #[test]
    fn thoughts_are_removed() {
        assert_eq!(strip_thinking("<think>hm {\"a\":0}</think> yes"), "yes");
        assert_eq!(strip_thinking("hm\n</think>\nyes"), "yes");
        assert_eq!(strip_thinking("yes"), "yes");
    }

    #[test]
    fn blocks() {
        assert_eq!(code_blocks("a\n```python\nprint(1)\n```\nb\n```c\nx\n```"), ["print(1)\n"]);
    }
}
