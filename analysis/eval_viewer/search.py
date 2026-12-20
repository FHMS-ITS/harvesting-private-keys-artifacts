from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence

Fields = Mapping[str, Sequence[object]]
Predicate = Callable[[Fields], bool]

_NUM, _STR = "num", "str"


class SearchError(ValueError):
    pass


_TOKEN_RE = re.compile(
    r"""
      (?P<ws>\s+)
    | (?P<and>&&)
    | (?P<or>\|\|)
    | (?P<lparen>\()
    | (?P<rparen>\))
    | (?P<op>==|!=|>=|<=|>|<)
    | (?P<str>"[^"]*"|'[^']*')
    | (?P<word>[^\s()&|=!<>"']+)
    """,
    re.VERBOSE,
)


def _tokenize(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if m is None:
            raise SearchError(f"unexpected character {text[pos]!r} at position {pos}")
        pos = m.end()
        kind = m.lastgroup
        if kind == "ws":
            continue
        assert kind is not None
        out.append((kind, m.group()))
    return out


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]], field_kinds: Mapping[str, str]) -> None:
        self._toks = tokens
        self._i = 0
        self._kinds = field_kinds

    def _peek(self) -> tuple[str, str]:
        return self._toks[self._i] if self._i < len(self._toks) else ("end", "")

    def _advance(self) -> tuple[str, str]:
        tok = self._peek()
        self._i += 1
        return tok

    def parse(self) -> tuple:
        if not self._toks:
            raise SearchError("empty query")
        node = self._parse_or()
        if self._i != len(self._toks):
            raise SearchError(f"unexpected trailing input near {self._peek()[1]!r}")
        return node

    def _parse_or(self) -> tuple:
        node = self._parse_and()
        while self._peek()[0] == "or":
            self._advance()
            node = ("or", node, self._parse_and())
        return node

    def _parse_and(self) -> tuple:
        node = self._parse_term()
        while self._peek()[0] == "and":
            self._advance()
            node = ("and", node, self._parse_term())
        return node

    def _parse_term(self) -> tuple:
        if self._peek()[0] == "lparen":
            self._advance()
            node = self._parse_or()
            if self._peek()[0] != "rparen":
                raise SearchError("missing closing ')'")
            self._advance()
            return node
        return self._parse_comparison()

    def _parse_comparison(self) -> tuple:
        f_kind, field = self._peek()
        if f_kind != "word":
            got = "end of input" if f_kind == "end" else repr(field)
            raise SearchError(f"expected a field name, got {got}")
        self._advance()
        if field not in self._kinds:
            known = ", ".join(sorted(self._kinds))
            raise SearchError(f"unknown field {field!r}; known fields: {known}")
        o_kind, op = self._peek()
        if o_kind != "op":
            raise SearchError(f"expected a comparison operator after {field!r}")
        self._advance()
        v_kind, raw = self._peek()
        if v_kind not in ("word", "str"):
            raise SearchError(f"expected a value after {op!r}")
        self._advance()
        value: object = raw[1:-1] if v_kind == "str" else raw
        kind = self._kinds[field]
        if kind == _NUM:
            try:
                value = float(value)  # type: ignore[arg-type]
            except ValueError:
                raise SearchError(f"field {field!r} takes a number, got {raw!r}") from None
        return ("cmp", field, op, kind, value)


_NUM_OPS: dict[str, Callable[[float, float], bool]] = {
    "==": lambda a, b: a == b,
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
}
_STR_OPS: dict[str, Callable[[str, str], bool]] = {
    "==": lambda a, b: a == b,
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
}


def _equal(kind: str, candidate: object, value: object) -> bool:
    if kind == _NUM:
        return float(candidate) == value  # type: ignore[arg-type]
    return str(candidate).casefold() == str(value).casefold()


def _apply(op: str, kind: str, candidate: object, value: object) -> bool:
    if kind == _NUM:
        return _NUM_OPS[op](float(candidate), value)  # type: ignore[arg-type]
    return _STR_OPS[op](str(candidate).casefold(), str(value).casefold())


def _evaluate(node: tuple, fields: Fields) -> bool:
    tag = node[0]
    if tag == "and":
        return _evaluate(node[1], fields) and _evaluate(node[2], fields)
    if tag == "or":
        return _evaluate(node[1], fields) or _evaluate(node[2], fields)
    _, field, op, kind, value = node
    candidates = fields.get(field, ())
    if op == "!=":
        return not any(_equal(kind, c, value) for c in candidates)
    return any(_apply(op, kind, c, value) for c in candidates)


def compile_query(text: str, field_kinds: Mapping[str, str]) -> Predicate:
    ast = _Parser(_tokenize(text), field_kinds).parse()
    return lambda fields: _evaluate(ast, fields)
