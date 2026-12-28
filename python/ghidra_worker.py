"""Headless Ghidra worker: JSON lines on stdin/stdout, the portable API on PyGhidra.

Started by Tandem's Rust server. Mirrors tandem_binja.backend.Backend method for method.
"""

import json
import os
import re
import sys
import traceback
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tandem_common import STDINT, ApiError, hexa, run_code, split_array, to_int  # noqa: E402

DECOMPILE_SECONDS = 60


class Backend:
    def __init__(self, project, program, consumer):
        from ghidra.app.decompiler import DecompInterface, DecompileOptions
        from ghidra.program.flatapi import FlatProgramAPI
        from ghidra.util.task import TaskMonitor

        self.project, self.program, self.consumer = project, program, consumer
        self.monitor = TaskMonitor.DUMMY
        self.flat = FlatProgramAPI(program)
        self.decompiler = DecompInterface()
        self.decompiler.setOptions(DecompileOptions())
        self.decompiler.openProgram(program)
        self.cache = {}

    def dispatch(self, method, args):
        fn = getattr(self, method, None)
        if method.startswith("_") or method in ("dispatch", "exec", "close") or not callable(fn):
            raise ApiError(f"no such method: {method}")
        return fn(**args)

    def exec(self, code, timeout):
        import ghidra
        import java
        import pyghidra

        scope = {"program": self.program, "currentProgram": self.program, "flat": self.flat,
                 "api": self, "ghidra": ghidra, "java": java, "pyghidra": pyghidra,
                 "monitor": self.monitor}
        tx = self.program.startTransaction("tandem exec")
        result = {"ok": False}
        try:
            result = run_code(code, scope, timeout)
        finally:
            self.program.endTransaction(tx, result["ok"])
        if not result["ok"]:
            result["error"] += "\n(changes made by this code were reverted)"
        return result

    def close(self):
        self.decompiler.dispose()
        self.program.release(self.consumer)
        self.project.close()

    # --- helpers

    def _change(self, title, fn):
        tx, ok = self.program.startTransaction(title), False
        try:
            result = fn()
            ok = True
            return result
        finally:
            self.program.endTransaction(tx, ok)

    def _at(self, value):
        return self.program.getAddressFactory().getDefaultAddressSpace().getAddress(value)

    def _addr(self, a):
        value = to_int(a)
        if value is not None:
            return self._at(value)
        for sym in self.program.getSymbolTable().getSymbols(a):
            if sym.getAddress().isMemoryAddress():
                return sym.getAddress()
        raise ApiError(f"ghidra: no address or symbol {a!r}")

    def _func(self, f):
        manager = self.program.getFunctionManager()
        if to_int(f) is not None:
            addr = self._addr(f)
            fn = manager.getFunctionAt(addr) or manager.getFunctionContaining(addr)
        else:
            fn = next((x for x in manager.getFunctions(True) if x.getName() == f), None)
        if fn is None:
            raise ApiError(f"ghidra: no function {f!r}")
        return fn

    def _decompiled(self, fn):
        stamp = self.program.getModificationNumber()
        key = fn.getEntryPoint().getOffset()
        if key in self.cache and self.cache[key][0] == stamp:
            return self.cache[key][1]
        result = self.decompiler.decompileFunction(fn, DECOMPILE_SECONDS, self.monitor)
        if not result.decompileCompleted():
            raise ApiError(f"ghidra: decompiling {fn.getName()} failed: {result.getErrorMessage()}")
        if len(self.cache) > 200:
            self.cache.clear()
        self.cache[key] = (stamp, result)
        return result

    def _symbol(self, fn, name):
        high = self._decompiled(fn).getHighFunction()
        for sym in high.getLocalSymbolMap().getSymbols():
            if sym.getName() == name:
                return high, sym
        raise ApiError(f"ghidra: no variable {name!r} in {fn.getName()}")

    def _parser(self, store):
        from ghidra.app.util.cparser.C import CParser

        return CParser(self.program.getDataTypeManager(), store, None)

    def _type(self, text):
        base, array = split_array(text)
        base = re.sub(r"\bconst\b", "", base).strip()
        if base == "void" and not array:
            from ghidra.program.model.data import VoidDataType

            return VoidDataType.dataType
        try:
            # A typedef handles pointers, arrays, `struct x *` and multi-word integers alike.
            parsed = self._parser(False).parse(f"typedef {base} __tandem_type{array};")
            return parsed.getDataType()
        except Exception as exc:
            error = _brief(exc)
        try:  # knows Ghidra's own names, such as undefined4
            from ghidra.util.data import DataTypeParser

            manager = self.program.getDataTypeManager()
            allowed = DataTypeParser.AllowedDataTypes.ALL
            return DataTypeParser(manager, manager, None, allowed).parse(f"{base}{array}")
        except Exception:
            raise ApiError(f"ghidra: cannot parse type {text!r}: {error}")

    def _install_stdint(self):
        manager = self.program.getDataTypeManager()
        missing = [n for n in STDINT if manager.getDataType(f"/{n}") is None]
        if missing:
            source = "".join(f"typedef {STDINT[n]} {n};\n" for n in missing)
            self._change("stdint types", lambda: self._parser(True).parse(source))

    # --- reading

    def info(self):
        p = self.program
        entries = [a.getOffset() for a in p.getSymbolTable().getExternalEntryPointIterator()]
        header = p.getSymbolTable().getSymbols("_start")
        entry = next((s.getAddress().getOffset() for s in header), None) or (entries[0] if entries else None)
        from ghidra.framework import Application

        return {
            "engine": "ghidra", "version": str(Application.getApplicationVersion()),
            "arch": str(p.getLanguageID()), "platform": str(p.getCompilerSpec().getCompilerSpecID()),
            "base": hexa(p.getImageBase().getOffset()), "entry": hexa(entry),
            "sections": [[str(b.getName()), hexa(b.getStart().getOffset()), b.getSize()]
                         for b in p.getMemory().getBlocks() if b.getStart().isLoadedMemoryAddress()],
            "sha256": str(p.getExecutableSHA256()),
            "database": str(self.project.getProjectLocator().getMarkerFile()),
            "functions": p.getFunctionManager().getFunctionCount(),
        }

    def rebase(self, delta):
        base = self.program.getImageBase().add(delta)
        self._change("rebase", lambda: self.program.setImageBase(base, True))
        return {"base": hexa(base.getOffset())}

    def analyze(self):
        import pyghidra
        from ghidra.program.util import GhidraProgramUtilities

        if not GhidraProgramUtilities.isAnalyzed(self.program):
            pyghidra.analyze(self.program)
        self._install_stdint()
        return {"functions": self.program.getFunctionManager().getFunctionCount()}

    def _ref(self, fn):
        addr = fn.getEntryPoint()
        return (hexa(addr.getOffset()) if addr.isMemoryAddress() else None, str(fn.getName()))

    def functions(self):
        from ghidra.program.model.symbol import SourceType

        listing, references = self.program.getListing(), self.program.getReferenceManager()
        memory, manager = self.program.getMemory(), self.program.getFunctionManager()
        strings = {}
        for data in listing.getDefinedData(True):
            if data.hasStringValue():
                for ref in references.getReferencesTo(data.getAddress()):
                    owner = manager.getFunctionContaining(ref.getFromAddress())
                    if owner:
                        strings.setdefault(owner.getEntryPoint().getOffset(), set()).add(str(data.getValue())[:200])
        out = []
        for f in manager.getFunctions(True):
            entry = f.getEntryPoint()
            block = memory.getBlock(entry)
            thunk = f.isThunk()
            blocks = 1
            if not thunk:
                blocks = self._block_count(f)
            out.append({
                "addr": hexa(entry.getOffset()), "name": str(f.getName()),
                "size": int(f.getBody().getNumAddresses()), "blocks": blocks,
                "params": int(f.getParameterCount()),
                "is_import": bool(thunk and f.getThunkedFunction(True).isExternal())
                or (block is not None and str(block.getName()) == "EXTERNAL"),
                "is_thunk": bool(thunk),
                "auto_name": f.getSymbol().getSource() == SourceType.DEFAULT,
                "section": str(block.getName()) if block else "",
                "callees": sorted((list(self._ref(c)) for c in f.getCalledFunctions(self.monitor)), key=str),
                "strings": sorted(strings.get(entry.getOffset(), ())),
            })
        return out

    def _block_count(self, f):
        from ghidra.program.model.block import BasicBlockModel

        blocks = BasicBlockModel(self.program).getCodeBlocksContaining(f.getBody(), self.monitor)
        count = 0
        while blocks.hasNext():
            blocks.next()
            count += 1
        return count

    def function(self, f):
        fn = self._func(f)
        high = self._decompiled(fn).getHighFunction()
        variables = []
        for sym in high.getLocalSymbolMap().getSymbols():
            storage, refs = sym.getStorage(), set()
            hv = sym.getHighVariable()
            if hv is not None:
                for node in hv.getInstances():
                    ops = [node.getDef()] + list(node.getDescendants() or [])
                    refs |= {op.getSeqnum().getTarget().getOffset() for op in ops if op is not None}
            stack = storage.isStackStorage()
            variables.append({
                "name": str(sym.getName()), "type": str(sym.getDataType().getDisplayName()),
                "size": int(sym.getSize()), "kind": "stack" if stack else "reg",
                "offset": int(storage.getStackOffset()) if stack else None,
                "param": int(sym.getCategoryIndex()) if sym.isParameter() else None,
                "refs": [hexa(a) for a in sorted(refs)],
            })
        variables.sort(key=lambda v: (v["param"] is None, v["param"] or 0, v["name"]))
        proto = high.getFunctionPrototype()
        return {
            "addr": hexa(fn.getEntryPoint().getOffset()), "name": str(fn.getName()),
            "size": int(fn.getBody().getNumAddresses()),
            "prototype": str(self._decompiled(fn).getDecompiledFunction().getSignature()).rstrip(";"),
            "return_type": str(proto.getReturnType().getDisplayName()) if proto.getReturnType() else "void",
            "comment": str(fn.getComment() or ""), "vars": variables,
            "callers": sorted({self._ref(c) for c in fn.getCallingFunctions(self.monitor)}, key=str),
            "callees": sorted({self._ref(c) for c in fn.getCalledFunctions(self.monitor)}, key=str),
        }

    def decompile(self, f):
        return str(self._decompiled(self._func(f)).getDecompiledFunction().getC()).strip()

    def disasm(self, f):
        fn = self._func(f)
        return "\n".join(f"{i.getAddress().getOffset():#x}  {i}"
                         for i in self.program.getListing().getInstructions(fn.getBody(), True))

    def il(self, f, level="pcode"):
        """Refined p-code; Ghidra has the one level, so the argument is accepted and ignored."""
        high = self._decompiled(self._func(f)).getHighFunction()
        return "\n".join(f"{op.getSeqnum().getTarget().getOffset():#x}  {op}" for op in high.getPcodeOps())

    def xrefs(self, a):
        manager, out = self.program.getFunctionManager(), []
        for ref in self.program.getReferenceManager().getReferencesTo(self._addr(a)):
            source = ref.getFromAddress()
            if not source.isMemoryAddress():
                continue
            owner = manager.getFunctionContaining(source)
            is_code = self.program.getListing().getInstructionContaining(source) is not None
            out.append({"from": hexa(source.getOffset()), "function": str(owner.getName()) if owner else None,
                        "kind": "code" if is_code else "data"})
        return out

    def strings(self, min_length=4):
        return [{"addr": hexa(d.getAddress().getOffset()), "value": str(d.getValue())}
                for d in self.program.getListing().getDefinedData(True)
                if d.hasStringValue() and d.getLength() >= min_length
                and d.getAddress().isLoadedMemoryAddress()]

    def imports(self):
        return sorted({str(s.getName()) for s in self.program.getSymbolTable().getExternalSymbols()})

    def exports(self):
        table = self.program.getSymbolTable()
        out = set()
        for addr in table.getExternalEntryPointIterator():
            sym = table.getPrimarySymbol(addr)
            if sym:
                out.add((hexa(addr.getOffset()), str(sym.getName())))
        return sorted(out)

    def read(self, a, length):
        return bytes(b & 0xFF for b in self.flat.getBytes(self._addr(a), length)).hex()

    def types(self):
        return sorted({str(t.getName()) for t in self.program.getDataTypeManager().getAllDataTypes()})

    def struct_accesses(self, f):
        """Offsets dereferenced from each pointer-like variable, as Ghidra's own struct recovery sees them."""
        from ghidra.app.decompiler.util import FillOutStructureHelper

        fn = self._func(f)
        high = self._decompiled(fn).getHighFunction()
        pointer, found = self.program.getDefaultPointerSize(), {}
        tx = self.program.startTransaction("probe structure")
        try:
            for sym in list(high.getLocalSymbolMap().getSymbols()):
                hv = sym.getHighVariable()
                if hv is None or sym.getSize() != pointer:
                    continue
                helper = FillOutStructureHelper(self.program, self.monitor)
                helper.processStructure(hv, fn, True, False, self.decompiler)
                accesses = {}
                for pairs, how in ((helper.getLoadPcodeOps(), "read"), (helper.getStorePcodeOps(), "write")):
                    for pair in pairs:
                        op = pair.getPcodeOp()
                        node = op.getOutput() if how == "read" else op.getInput(2)
                        key = (int(pair.getOffset()), int(node.getSize()) if node is not None else 0)
                        if 0 <= key[0] < 0x10000:
                            accesses.setdefault(key, set()).add(how)
                if accesses:
                    found[str(sym.getName())] = [{"offset": o, "size": s, "how": sorted(k)}
                                                 for (o, s), k in sorted(accesses.items())]
        finally:
            self.program.endTransaction(tx, False)
        return found

    def search_api(self, query):
        """Finds classes in Ghidra's javadoc; an exact class name lists its methods."""
        path = os.path.join(os.environ["GHIDRA_INSTALL_DIR"], "docs", "GhidraAPI_javadoc.zip")
        with zipfile.ZipFile(path) as docs:
            names = [n for n in docs.namelist() if n.startswith("api/ghidra/") and n.endswith(".json")]
            cls, _, member = query.strip().partition("#")
            exact = [n for n in names if n[4:-5].replace("/", ".") == cls or n.rsplit("/", 1)[1][:-5] == cls]
            if exact:
                doc = json.loads(docs.read(exact[0]))
                lines = [f"{doc.get('name')} ({exact[0][4:-5].replace('/', '.')})", str(doc.get("comment", ""))[:300]]
                for m in doc.get("methods", []):
                    if member and member.lower() not in m.get("name", "").lower():
                        continue
                    lines.append(f"{m.get('javadoc' if member else 'name', '')}{m.get('signature', '')}  "
                                 f"{str(m.get('comment', '')).split('.')[0][:120]}")
                return "\n".join(lines)[:8000]
        words = query.lower().split()
        hits = [n[4:-5].replace("/", ".") for n in names if all(w in n.lower() for w in words)]
        return "\n".join(hits[:60]) or "no match (Ghidra search matches class names only)"

    # --- changing

    def rename_function(self, f, name):
        from ghidra.program.model.symbol import SourceType

        fn = self._func(f)
        auto = fn.getSymbol().getSource() == SourceType.DEFAULT
        old = None if auto else str(fn.getName())
        if name is None:
            self._change("reset name", lambda: fn.setName(None, SourceType.DEFAULT))
        else:
            self._change("rename function", lambda: fn.setName(name, SourceType.USER_DEFINED))
        return {"old": old, "new": str(fn.getName())}

    def _update(self, f, var, name, datatype):
        from ghidra.program.model.pcode import HighFunctionDBUtil
        from ghidra.program.model.symbol import SourceType

        fn = self._func(f)
        high, sym = self._symbol(fn, var)
        old = str(sym.getDataType().getDisplayName())

        def apply():
            if sym.isParameter():
                HighFunctionDBUtil.commitParamsToDatabase(
                    high, False, HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, SourceType.USER_DEFINED)
            # A null type resets the variable to the decompiler's guess, losing one set earlier.
            keep = sym.getDataType() if sym.isTypeLocked() else None
            HighFunctionDBUtil.updateDBVariable(sym, name, datatype or keep, SourceType.USER_DEFINED)

        self._change("update variable", apply)
        return old

    def create_function(self, a):
        addr = self._addr(a)
        if self.program.getFunctionManager().getFunctionAt(addr) is not None:
            return {"old": True, "new": True}

        def apply():
            if self.program.getListing().getInstructionAt(addr) is None:
                self.flat.disassemble(addr)
            if self.flat.createFunction(addr, None) is None:
                raise ApiError(f"ghidra: could not create a function at {addr}")

        self._change("create function", apply)
        self._change("analyze new function", lambda: self.flat.analyzeChanges(self.program))
        return {"old": None, "new": True}

    def rename_variable(self, f, var, name):
        self._update(f, var, name, None)
        return {"old": var, "new": name}

    def retype_variable(self, f, var, type):
        parsed = self._type(type)
        old = self._update(f, var, None, parsed)
        return {"old": old, "new": str(parsed.getDisplayName())}

    def set_prototype(self, f, prototype):
        from ghidra.app.cmd.function import ApplyFunctionSignatureCmd, FunctionRenameOption
        from ghidra.program.model.symbol import SourceType

        fn = self._func(f)
        old = str(fn.getPrototypeString(False, False))
        source = re.sub(r"\bconst\b|__\w+$", "", prototype.strip().rstrip(";")).strip() + ";"
        parser = self._parser(False)
        try:
            parser.parse(source)
            signature = next(iter(parser.getFunctions().values()))
        except Exception as exc:
            raise ApiError(f"ghidra: cannot parse prototype {prototype!r}: {_brief(exc)}")
        # The name is left alone, as in Binary Ninja: renaming is a change of its own.
        command = ApplyFunctionSignatureCmd(fn.getEntryPoint(), signature, SourceType.USER_DEFINED,
                                            True, FunctionRenameOption.NO_CHANGE)

        def apply():
            if not command.applyTo(self.program):
                raise ApiError(f"ghidra: {command.getStatusMsg()}")
            if fn.hasUnknownCallingConventionName():
                fn.setCallingConvention(self.program.getCompilerSpec().getDefaultCallingConvention().getName())

        self._change("set prototype", apply)
        return {"old": old, "new": str(fn.getPrototypeString(False, False))}

    def comment_function(self, f, text):
        fn = self._func(f)
        old = str(fn.getComment() or "")
        self._change("comment", lambda: fn.setComment(text or None))
        return {"old": old, "new": text}

    def comment_at(self, a, text):
        from ghidra.program.model.listing import CommentType

        addr, listing = self._addr(a), self.program.getListing()
        # PRE comments are the ones the decompiler shows as well.
        old = str(listing.getComment(CommentType.PRE, addr) or "")
        self._change("comment", lambda: listing.setComment(addr, CommentType.PRE, text or None))
        return {"old": old, "new": text}

    def define_types(self, source):
        from ghidra.program.model.data import Structure

        manager = self.program.getDataTypeManager()
        before = {str(t.getName()) for t in manager.getAllDataTypes()}
        parser = self._parser(True)
        try:
            self._change("define types", lambda: parser.parse(source))
        except Exception as exc:
            raise ApiError(f"ghidra: cannot parse types: {_brief(exc)}")
        named = {}
        for table in (parser.getComposites(), parser.getEnums(), parser.getTypes()):
            for name in table.keySet():
                named[str(name)] = table.get(name)
        out = []
        for name, t in named.items():
            if not re.search(rf"\b{re.escape(name)}\b", source) or name in STDINT:
                continue
            members = []
            if isinstance(t, Structure):
                members = [{"offset": int(c.getOffset()), "name": str(c.getFieldName() or ""),
                            "type": str(c.getDataType().getDisplayName()), "size": int(c.getLength())}
                           for c in t.getDefinedComponents()]
            out.append({"name": name, "size": int(t.getLength()), "members": members, "existed": name in before})
        if not out:
            raise ApiError("ghidra: no type definition in source")
        return out

    def delete_type(self, name):
        from java.util import ArrayList

        found = ArrayList()
        manager = self.program.getDataTypeManager()
        manager.findDataTypes(name, found)
        self._change("delete type", lambda: [manager.remove(t) for t in found])
        return {"old": name, "new": None}

    def rename_data(self, a, name):
        from ghidra.program.model.symbol import SourceType

        addr, table = self._addr(a), self.program.getSymbolTable()
        sym = table.getPrimarySymbol(addr)
        old = str(sym.getName()) if sym else None

        def apply():
            if name is None:
                if sym is not None:
                    sym.delete()
            elif sym is not None:
                sym.setName(name, SourceType.USER_DEFINED)
            else:
                table.createLabel(addr, name, SourceType.USER_DEFINED)

        self._change("rename data", apply)
        return {"old": old, "new": name}

    def retype_data(self, a, type):
        from ghidra.program.model.data import DataUtilities

        addr, parsed = self._addr(a), self._type(type)
        data = self.program.getListing().getDefinedDataAt(addr)
        old = str(data.getDataType().getDisplayName()) if data else None
        mode = DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA
        self._change("retype data", lambda: DataUtilities.createData(self.program, addr, parsed, -1, mode))
        return {"old": old, "new": type}

    def save(self, path=None):
        self.program.save("tandem", self.monitor)
        return {"path": str(self.project.getProjectLocator().getMarkerFile())}


def _brief(exc):
    return str(exc).strip().split("\n")[0][:300]


def open_program(binary, directory, name):
    """Opens `name` in the project at `directory`, importing `binary` the first time."""
    import pyghidra
    from java.io import File

    os.makedirs(directory, exist_ok=True)
    try:
        project = pyghidra.open_project(directory, name, create=True)
    except Exception as exc:
        if "lock" in str(exc).lower() or "LockException" in type(exc).__name__:
            raise ApiError(f"ghidra: project {directory}/{name}.gpr is open elsewhere; close it in Ghidra first")
        raise
    try:
        if project.getProjectData().getFile(f"/{name}") is None:
            loader = pyghidra.program_loader().project(project).source(File(binary)).name(name)
            with loader.load() as results:
                results.getPrimary().save(pyghidra.task_monitor())
        program, consumer = pyghidra.consume_program(project, f"/{name}")
        return Backend(project, program, consumer)
    except BaseException:
        project.close()
        raise


def main():
    # Ghidra logs to stdout, so the protocol keeps the real one and everything else gets stderr.
    wire = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)
    import pyghidra

    pyghidra.start(install_dir=os.environ["GHIDRA_INSTALL_DIR"])
    programs = {}
    for line in sys.stdin:
        request = json.loads(line)
        op, handle, args = request["op"], request.get("handle"), request.get("args") or {}
        try:
            if op == "open":
                if handle not in programs:
                    programs[handle] = open_program(**args)
                result = programs[handle].info()
            elif op == "close":
                if handle in programs:
                    programs.pop(handle).close()
                result = None
            elif handle not in programs:
                raise ApiError("ghidra: binary is not open")
            elif op == "exec":
                result = programs[handle].exec(**args)
            else:
                result = programs[handle].dispatch(op, args)
            reply = {"ok": True, "result": result}
        except ApiError as exc:
            reply = {"ok": False, "error": str(exc)}
        except Exception as exc:
            reply = {"ok": False, "error": f"{type(exc).__name__}: {_brief(exc)}"}
            traceback.print_exc()
        reply["id"] = request["id"]
        wire.write(json.dumps(reply, default=str) + "\n")
        wire.flush()
    for backend in programs.values():
        backend.close()


if __name__ == "__main__":
    main()
