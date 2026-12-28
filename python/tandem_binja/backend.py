"""The portable analysis API, implemented on Binary Ninja. Mirrors ghidra_worker.Backend."""

import inspect
import hashlib

import binaryninja as bn
from binaryninja import MediumLevelILOperation as M
from binaryninja import Symbol, SymbolType, VariableSourceType

from .tandem_common import ApiError, hexa, run_code, to_int

IMPORTS = (
    SymbolType.ImportedFunctionSymbol,
    SymbolType.ImportAddressSymbol,
    SymbolType.ExternalSymbol,
)


class Backend:
    def __init__(self, bv):
        self.bv = bv

    def dispatch(self, method, args):
        fn = getattr(self, method, None)
        if method.startswith("_") or method in ("dispatch", "exec") or not callable(fn):
            raise ApiError(f"no such method: {method}")
        return fn(**args)

    def exec(self, code, timeout):
        state = self.bv.begin_undo_actions()
        result = run_code(code, {"bv": self.bv, "bn": bn, "api": self}, timeout)
        if result["ok"]:
            self.bv.commit_undo_actions(state)
        else:
            self.bv.revert_undo_actions(state)
            result["error"] += "\n(changes made by this code were reverted)"
        self._settle()
        return result

    # --- helpers

    def _settle(self):
        self.bv.update_analysis_and_wait()

    def _func(self, f):
        addr = to_int(f)
        if addr is not None:
            fn = self.bv.get_function_at(addr)
            if fn is None:
                containing = self.bv.get_functions_containing(addr)
                fn = containing[0] if containing else None
        else:
            found = self.bv.get_functions_by_name(f)
            # An import has a stub and sometimes an external twin; prefer the one with code.
            found.sort(key=lambda x: (x.symbol.type == SymbolType.ExternalSymbol, x.start))
            fn = found[0] if found else None
        if fn is None:
            raise ApiError(f"binja: no function {f!r}")
        return fn

    def _addr(self, a):
        addr = to_int(a)
        if addr is None:
            symbols = self.bv.get_symbols_by_name(a)
            if not symbols:
                raise ApiError(f"binja: no address or symbol {a!r}")
            addr = symbols[0].address
        return addr

    def _var(self, fn, name):
        candidates = list(fn.parameter_vars) + list(fn.vars)
        for v in candidates:
            if v.name == name:
                return v
        raise ApiError(f"binja: no variable {name!r} in {fn.name}")

    def _type(self, text):
        try:
            return self.bv.parse_type_string(text)[0]
        except SyntaxError as exc:
            raise ApiError(f"binja: cannot parse type {text!r}: {exc}")

    def _section(self, addr):
        sections = self.bv.get_sections_at(addr)
        return sections[0].name if sections else ""

    # --- reading

    def info(self):
        raw = self.bv.file.raw
        data = raw.read(0, raw.length)
        return {
            "engine": "binja", "version": bn.core_version(),
            "arch": self.bv.arch.name if self.bv.arch else None,
            "platform": self.bv.platform.name if self.bv.platform else None,
            "base": hexa(self.bv.start), "entry": hexa(self.bv.entry_point),
            "sections": [[s.name, hexa(s.start), s.length] for s in self.bv.sections.values()],
            "sha256": hashlib.sha256(data).hexdigest(),
            "database": self.bv.file.filename if self.bv.file.has_database else None,
            "functions": len(self.bv.functions),
        }

    def write_raw(self, path):
        raw = self.bv.file.raw
        with open(path, "wb") as out:
            out.write(raw.read(0, raw.length))
        return path

    def functions(self):
        strings, imports = {}, {}
        for s in self.bv.strings:
            for ref in self.bv.get_code_refs(s.start):
                if ref.function:
                    strings.setdefault(ref.function.start, []).append(s.value[:200])
        # Calls that go through an import table have no callee function to list.
        for name, fn in self._import_calls():
            imports.setdefault(fn.start, set()).add(name)
        out = []
        for f in self.bv.functions:
            callees = [[hexa(c.start), c.name] for c in f.callees]
            known = {name for _, name in callees}
            callees += [[None, n] for n in sorted(imports.get(f.start, ())) if n not in known]
            out.append({
                "addr": hexa(f.start), "name": f.name, "size": f.total_bytes,
                "blocks": len(f.basic_blocks), "params": len(f.parameter_vars),
                "is_import": f.symbol.type in IMPORTS,
                "is_library": f.symbol.type == SymbolType.LibraryFunctionSymbol, "is_thunk": f.is_thunk,
                "auto_name": f.name.startswith("sub_") and f.symbol.auto,
                "section": self._section(f.start), "callees": callees,
                "strings": sorted(set(strings.get(f.start, []))),
            })
        return out

    def function(self, f):
        fn = self._func(f)
        params = list(fn.parameter_vars)
        shown = {v for v in (fn.hlil.vars if fn.hlil else [])} | set(params)
        if fn.hlil:
            shown |= set(fn.hlil.aliased_vars)
        variables, mlil = [], fn.mlil
        for v in sorted(shown, key=lambda v: (v not in params, str(v.name))):
            if v.name.startswith("__") and v not in params:
                continue
            refs = set()
            if mlil:
                refs = {i.address for i in mlil.get_var_definitions(v)}
                refs |= {i.address for i in mlil.get_var_uses(v)}
            stack = v.source_type == VariableSourceType.StackVariableSourceType
            variables.append({
                "name": v.name, "type": str(v.type), "size": v.type.width if v.type else 0,
                "kind": "stack" if stack else "reg", "offset": v.storage if stack else None,
                "param": params.index(v) if v in params else None,
                "refs": [hexa(a) for a in sorted(refs)],
            })
        return {
            "addr": hexa(fn.start), "name": fn.name, "size": fn.total_bytes,
            "prototype": self._prototype(fn),
            "return_type": str(fn.return_type), "comment": fn.comment, "vars": variables,
            "callers": sorted({(hexa(c.start), c.name) for c in fn.callers}),
            "callees": sorted({(hexa(c.start), c.name) for c in fn.callees}
                              | {(None, name) for name, user in self._import_calls() if user == fn}, key=str),
        }

    def _import_calls(self):
        """(name, function) for each use of an import table, which `callees` leaves out."""
        for sym in self.bv.get_symbols_of_type(SymbolType.ImportAddressSymbol):
            for ref in self.bv.get_code_refs(sym.address):
                # ARM64's adrp loads a page address, which is also that of the table's first entry.
                if ref.function and not (self.bv.get_disassembly(ref.address) or "").startswith("adrp"):
                    yield sym.short_name, ref.function

    @staticmethod
    def _prototype(fn):
        return f"{fn.type.get_string_before_name()} {fn.name}{fn.type.get_string_after_name()}"

    def decompile(self, f):
        fn = self._func(f)
        if fn.hlil is None:
            raise ApiError(f"binja: {fn.name} has no decompilation (analysis skipped it?)")
        try:
            body = "\n".join(str(line) for line in fn.pseudo_c.get_linear_lines(fn.hlil.root))
        except Exception:
            body = "\n".join(str(line) for line in fn.hlil.root.lines)
        return f"{self._prototype(fn)}\n{body}"

    def disasm(self, f):
        fn, lines = self._func(f), []
        for block in sorted(fn.basic_blocks, key=lambda b: b.start):
            for line in block.disassembly_text:
                lines.append(f"{line.address:#x}  {line}")
        return "\n".join(lines)

    def il(self, f, level="hlil"):
        fn = self._func(f)
        if level not in ("llil", "mlil", "hlil"):
            raise ApiError("binja: level is one of llil, mlil, hlil")
        il = getattr(fn, level)
        if level == "hlil":
            return "\n".join(f"{l.address:#x}  {l}" for l in il.root.lines)
        return "\n".join(f"{i.address:#x}  {i}" for i in il.instructions)

    def xrefs(self, a):
        addr = self._addr(a)
        out = [{"from": hexa(r.address), "function": r.function.name if r.function else None,
                "kind": "code"} for r in self.bv.get_code_refs(addr)]
        return out + [{"from": hexa(r), "function": None, "kind": "data"}
                      for r in self.bv.get_data_refs(addr)]

    def strings(self, min_length=4):
        return [{"addr": hexa(s.start), "value": s.value} for s in self.bv.strings
                if s.length >= min_length]

    def imports(self):
        names = {s.short_name for t in IMPORTS for s in self.bv.get_symbols_of_type(t)}
        return sorted(names)

    def exports(self):
        kinds = (bn.SymbolBinding.GlobalBinding, bn.SymbolBinding.WeakBinding)
        return sorted({(hexa(s.address), s.short_name) for s in self.bv.get_symbols()
                       if s.binding in kinds and s.type in (SymbolType.FunctionSymbol, SymbolType.DataSymbol)})

    def read(self, a, length):
        return self.bv.read(self._addr(a), length).hex()

    def types(self):
        return sorted(str(name) for name, _ in self.bv.types.items())

    def struct_accesses(self, f):
        """Offsets dereferenced from each pointer-like variable: the raw material for a struct."""
        fn, found = self._func(f), {}
        if fn.mlil is None:
            return {}
        ssa = fn.mlil.ssa_form

        def root(var, depth=0):
            """Follows plain copies back, so *(rax + 4) after rax = arg1 counts for arg1."""
            definition = ssa.get_ssa_var_definition(var)
            if depth < 16 and definition is not None and definition.operation == M.MLIL_SET_VAR_SSA \
                    and definition.src.operation == M.MLIL_VAR_SSA:
                return root(definition.src.src, depth + 1)
            return var.var

        def split(expr):
            if expr.operation == M.MLIL_VAR_SSA:
                return root(expr.src), 0
            if expr.operation == M.MLIL_ADD and expr.left.operation == M.MLIL_VAR_SSA \
                    and expr.right.operation == M.MLIL_CONST:
                return root(expr.left.src), expr.right.constant
            return None, 0

        def note(expr, extra, size, kind):
            var, offset = split(expr)
            if var is not None and 0 <= offset + extra < 0x10000:
                key = (offset + extra, size)
                found.setdefault(var.name, {}).setdefault(key, set()).add(kind)

        def visit(node):
            op = node.operation
            if op == M.MLIL_LOAD_SSA:
                note(node.src, 0, node.size, "read")
            elif op == M.MLIL_LOAD_STRUCT_SSA:
                note(node.src, node.offset, node.size, "read")
            elif op == M.MLIL_STORE_SSA:
                note(node.dest, 0, node.src.size, "write")
            elif op == M.MLIL_STORE_STRUCT_SSA:
                note(node.dest, node.offset, node.src.size, "write")
            elif op in (M.MLIL_CALL_SSA, M.MLIL_TAILCALL_SSA):
                for param in node.params:
                    if param.operation == M.MLIL_ADD:
                        note(param, 0, 0, "passed")
            for operand in node.operands:
                for item in operand if isinstance(operand, list) else [operand]:
                    if isinstance(item, bn.MediumLevelILInstruction):
                        visit(item)

        for ins in ssa.instructions:
            visit(ins)
        return {name: [{"offset": o, "size": s, "how": sorted(kinds)}
                       for (o, s), kinds in sorted(accesses.items())]
                for name, accesses in found.items()}

    def search_api(self, query):
        """Finds classes and members of the binaryninja module. 'Class' or 'Class.member' describes it."""
        query = query.strip()
        head, _, member = query.partition(".")
        cls = getattr(bn, head, None)
        if inspect.isclass(cls):
            target = getattr(cls, member, None) if member else cls
            if target is not None and member:
                return f"{query}{_signature(target)}\n{inspect.getdoc(target) or ''}"[:4000]
            names = [f"{n}{_signature(v)}  {_first_line(v)}" for n, v in inspect.getmembers(cls)
                     if not n.startswith("_")]
            return f"{head}: {_first_line(cls)}\n" + "\n".join(names)[:8000]
        hits, words = [], query.lower().split()
        for cname, cls in inspect.getmembers(bn, inspect.isclass):
            for name, value in [(None, cls)] + [m for m in vars(cls).items() if not m[0].startswith("_")]:
                full = cname if name is None else f"{cname}.{name}"
                if all(w in full.lower() for w in words):
                    hits.append(f"{full}{_signature(value)}  {_first_line(value)}")
        return "\n".join(hits[:60]) or "no match"

    # --- changing. Each returns {"old": ..., "new": ...} so that the caller can undo it.

    def rename_function(self, f, name):
        fn = self._func(f)
        old = None if fn.symbol.auto else fn.name
        fn.name = name
        self._settle()
        return {"old": old, "new": fn.name}

    def create_function(self, a):
        addr = self._addr(a)
        if self.bv.get_function_at(addr) is not None:
            return {"old": True, "new": True}
        self.bv.create_user_function(addr)
        self._settle()
        if self.bv.get_function_at(addr) is None:
            raise ApiError(f"binja: could not create a function at {addr:#x}")
        return {"old": None, "new": True}

    def rename_variable(self, f, var, name):
        fn = self._func(f)
        v = self._var(fn, var)
        if name != var and any(o.name == name for o in fn.vars):
            raise ApiError(f"binja: {fn.name} already has a variable {name!r}")
        fn.create_user_var(v, v.type, name)
        self._settle()
        return {"old": var, "new": name}

    def retype_variable(self, f, var, type):
        fn = self._func(f)
        v, parsed = self._var(fn, var), self._type(type)
        old = str(v.type)
        fn.create_user_var(v, parsed, v.name)
        self._settle()
        return {"old": old, "new": str(parsed)}

    def set_prototype(self, f, prototype):
        fn = self._func(f)
        old = self._prototype(fn)
        parsed = self._type(prototype.rstrip().rstrip(";"))
        if parsed.type_class != bn.TypeClass.FunctionTypeClass:
            raise ApiError("binja: not a function prototype")
        fn.type = parsed
        self._settle()
        return {"old": old, "new": self._prototype(fn)}

    def comment_function(self, f, text):
        fn = self._func(f)
        old, fn.comment = fn.comment, text
        return {"old": old, "new": text}

    def comment_at(self, a, text):
        addr = self._addr(a)
        containing = self.bv.get_functions_containing(addr)
        target = containing[0] if containing else self.bv
        old = target.get_comment_at(addr)
        target.set_comment_at(addr, text)
        return {"old": old, "new": text}

    def define_types(self, source):
        try:
            parsed = self.bv.parse_types_from_string(source)
        except SyntaxError as exc:
            raise ApiError(f"binja: cannot parse types: {exc}")
        if not parsed.types:
            raise ApiError("binja: no type definition in source")
        existing = {str(n) for n, _ in self.bv.types.items()}
        for name, t in parsed.types.items():
            self.bv.define_user_type(name, t)
        self._settle()
        out = []
        for name in parsed.types:
            t = self.bv.get_type_by_name(name)
            members = []
            if isinstance(t, bn.StructureType):
                members = [{"offset": m.offset, "name": m.name, "type": str(m.type), "size": m.type.width}
                           for m in t.members]
            out.append({"name": str(name), "size": t.width, "members": members,
                        "existed": str(name) in existing})
        return out

    def delete_type(self, name):
        self.bv.undefine_user_type(name)
        self._settle()
        return {"old": name, "new": None}

    def rename_data(self, a, name):
        addr = self._addr(a)
        sym = self.bv.get_symbol_at(addr)
        if name is not None:
            self.bv.define_user_symbol(Symbol(SymbolType.DataSymbol, addr, name))
        elif sym is not None:
            self.bv.undefine_user_symbol(sym)
        self._settle()
        return {"old": sym.name if sym else None, "new": name}

    def retype_data(self, a, type):
        addr = self._addr(a)
        var = self.bv.get_data_var_at(addr)
        self.bv.define_user_data_var(addr, self._type(type))
        self._settle()
        return {"old": str(var.type) if var else None, "new": type}

    def save(self, path=None):
        self._settle()
        if self.bv.file.has_database:
            ok, path = self.bv.file.save_auto_snapshot(), self.bv.file.filename
        else:
            if not path:
                raise ApiError("binja: no database yet, a path is needed")
            ok = self.bv.create_database(path)
        if not ok:
            raise ApiError(f"binja: saving {path} failed")
        return {"path": path}


def _signature(value):
    if isinstance(value, property):
        return ""
    try:
        return str(inspect.signature(value))
    except (TypeError, ValueError):
        return ""


def _first_line(value):
    return (inspect.getdoc(value) or "").split("\n")[0][:120]
