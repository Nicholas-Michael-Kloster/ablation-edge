"""
Pure Python 3.10+ stdlib ES2022+ lexical & structural JavaScript syntax validator.

Pure-stdlib ES2022+ JavaScript lexical and structural syntax validator for ablation-edge
tests without requiring Node.js or external npm parsers.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Optional

VALID_REGEX_FLAGS: frozenset[str] = frozenset("dgimsuvy")

REGEX_PREFIX_KEYWORDS: frozenset[str] = frozenset(
    {
        "return",
        "throw",
        "case",
        "default",
        "delete",
        "void",
        "typeof",
        "yield",
        "await",
        "in",
        "instanceof",
        "of",
        "new",
        "else",
        "do",
    }
)

CONTROL_HEADER_PAREN_KEYWORDS: frozenset[str] = frozenset({"if", "while", "for", "with"})
EMPTY_PAREN_CHECK_KEYWORDS: frozenset[str] = frozenset({"if", "while", "for", "switch", "with", "catch"})
METHOD_MODIFIER_KEYWORDS: frozenset[str] = frozenset({"async", "static", "get", "set"})

ASSIGNMENT_OPERATORS: frozenset[str] = frozenset(
    {
        "=",
        "+=",
        "-=",
        "*=",
        "/=",
        "%=",
        "**=",
        "<<=",
        ">>=",
        ">>>=",
        "&=",
        "|=",
        "^=",
        "&&=",
        "||=",
        "??=",
    }
)

OBJECT_PREFIX_PUNCT: frozenset[str] = frozenset(
    {
        "=",
        "+=",
        "-=",
        "*=",
        "/=",
        "%=",
        "**=",
        "<<=",
        ">>=",
        ">>>=",
        "&=",
        "|=",
        "^=",
        "&&=",
        "||=",
        "??=",
        "(",
        "[",
        ",",
        "?",
        "=>",
        "...",
        "!",
        "~",
        "+",
        "-",
        "*",
        "/",
        "%",
        "**",
        "<",
        ">",
        "<=",
        ">=",
        "==",
        "!=",
        "===",
        "!==",
        "&",
        "|",
        "^",
        "&&",
        "||",
        "??",
    }
)

OBJECT_PREFIX_KEYWORDS: frozenset[str] = frozenset(
    {
        "return",
        "throw",
        "yield",
        "await",
        "default",
        "typeof",
        "void",
        "delete",
        "in",
        "instanceof",
        "of",
        "new",
    }
)

PUNCT_4: frozenset[str] = frozenset({">>>="})
PUNCT_3: frozenset[str] = frozenset({"===", "!==", ">>>", "<<=", ">>=", "**=", "&&=", "||=", "??=", "..."})
PUNCT_2: frozenset[str] = frozenset(
    {
        "=>",
        "++",
        "--",
        "**",
        "<<",
        ">>",
        "<=",
        ">=",
        "==",
        "!=",
        "&&",
        "||",
        "??",
        "+=",
        "-=",
        "*=",
        "/=",
        "%=",
        "&=",
        "|=",
        "^=",
    }
)
PUNCT_1: frozenset[str] = frozenset("()[]{}.,;:?=!~+-*/%<>&|^")

HEX_DIGITS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
BIN_DIGITS: frozenset[str] = frozenset("01")
OCT_DIGITS: frozenset[str] = frozenset("01234567")
DEC_DIGITS: frozenset[str] = frozenset("0123456789")

IDENT_START_CATEGORIES: frozenset[str] = frozenset({"Lu", "Ll", "Lt", "Lm", "Lo", "Nl"})
IDENT_PART_CATEGORIES: frozenset[str] = frozenset({"Lu", "Ll", "Lt", "Lm", "Lo", "Nl", "Mn", "Mc", "Nd", "Pc"})


@dataclass
class _DelimFrame:
    kind: str  # "(", "[", "{", "`", "${"
    line: int
    col: int
    is_ctrl_header: bool = False
    brace_kind: str = "block"  # "block", "object", "class" (for "{")
    ternary_depth: int = 0
    empty_ctrl_meta: Optional[tuple[str, int, int, bool, bool, Optional[str], str]] = None
    had_inner_token: bool = False


@dataclass
class _Token:
    kind: str  # IDENT, PRIVATE_IDENT, NUMBER, STRING, TEMPLATE_TAIL, REGEX, PUNCT
    value: str
    line: int
    col: int


def _is_line_terminator(ch: str) -> bool:
    return ch in ("\n", "\r", "\u2028", "\u2029")


def _is_whitespace(ch: str) -> bool:
    if ch in (" ", "\t", "\v", "\f", "\xa0", "\ufeff"):
        return True
    if not ch.isascii():
        return unicodedata.category(ch) == "Zs"
    return False


def _is_ident_start(ch: str) -> bool:
    if ch.isascii():
        return ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ch == "_" or ch == "$"
    return unicodedata.category(ch) in IDENT_START_CATEGORIES


def _is_ident_part(ch: str) -> bool:
    if ch.isascii():
        return ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch == "_" or ch == "$"
    if ch in ("\u200c", "\u200d"):
        return True
    return unicodedata.category(ch) in IDENT_PART_CATEGORIES


def validate_js_syntax(
    source: str,
    filename: str = "<input>",
    *,
    structural: bool = True,
) -> list[str]:
    """
    Validate ES2022+ JavaScript lexical and structural syntax using pure Python 3.10+ stdlib.

    Returns a list of error strings (`filename:line:col: message`). An empty list means valid.
    """
    errors: list[str] = []
    n = len(source)
    i = 0
    line = 1
    col = 1

    stack: list[_DelimFrame] = []
    top_ternary_depth = 0
    mode = "CODE"  # "CODE" or "TEMPLATE"

    can_start_regex = True
    prev_tok: Optional[_Token] = None
    prev_prev_tok: Optional[_Token] = None
    prev_was_dot = False  # True if prev_tok was "." or "?."
    prev_preceded_by_dot = False  # True if prev_tok itself was preceded by "." or "?."
    prev_was_method_mod = False  # True if prev_tok was async/static/*/get/set (not after ./?.)
    colon_was_ternary = False
    pending_class_depths: list[int] = []
    pending_empty_ctrl: Optional[tuple[str, int, int, bool, bool, Optional[str], str]] = None

    def add_err(err_line: int, err_col: int, msg: str) -> None:
        errors.append(f"{filename}:{err_line}:{err_col}: {msg}")

    def advance_one() -> None:
        nonlocal i, line, col
        ch = source[i]
        if ch == "\r":
            if i + 1 < n and source[i + 1] == "\n":
                i += 2
            else:
                i += 1
            line += 1
            col = 1
        elif ch in ("\n", "\u2028", "\u2029"):
            i += 1
            line += 1
            col = 1
        else:
            i += 1
            col += 1

    def enclosing_brace_kind() -> str:
        for frame in reversed(stack):
            if frame.kind == "{":
                return frame.brace_kind
        return "block"

    def current_ternary_depth() -> int:
        if stack:
            return stack[-1].ternary_depth
        return top_ternary_depth

    def set_current_ternary_depth(val: int) -> None:
        nonlocal top_ternary_depth
        if stack:
            stack[-1].ternary_depth = val
        else:
            top_ternary_depth = val

    def mark_parent_paren_non_empty() -> None:
        if stack and stack[-1].kind == "(":
            stack[-1].had_inner_token = True

    def resolve_pending_empty_ctrl(next_tok: Optional[_Token]) -> None:
        nonlocal pending_empty_ctrl
        if pending_empty_ctrl is None:
            return
        kw, kw_line, kw_col, had_dot, had_mod, kw_prev_val, enc_brace = pending_empty_ctrl
        pending_empty_ctrl = None
        if not structural:
            return
        if had_dot or had_mod:
            return
        next_is_lbrace = next_tok is not None and next_tok.kind == "PUNCT" and next_tok.value == "{"
        if next_is_lbrace:
            if enc_brace in ("object", "class"):
                return
            if kw == "catch" and kw_prev_val in ("{", ",", ";"):
                return
        add_err(kw_line, kw_col, f"Empty parentheses in '{kw} ()'")

    def emit_token(tok: _Token) -> None:
        nonlocal can_start_regex, prev_tok, prev_prev_tok
        nonlocal prev_was_dot, prev_preceded_by_dot, prev_was_method_mod
        nonlocal colon_was_ternary

        resolve_pending_empty_ctrl(tok)

        if structural and prev_tok is not None:
            # 1. Trailing '.' or '?.' before ';', ')', ']', '}', ','
            if prev_tok.kind == "PUNCT" and prev_tok.value in (".", "?."):
                if tok.kind == "PUNCT" and tok.value in (";", ")", "]", "}", ","):
                    add_err(prev_tok.line, prev_tok.col, f"Trailing '{prev_tok.value}' before '{tok.value}'")

            # 2. Leading comma inside parens: '( ,'
            if prev_tok.kind == "PUNCT" and prev_tok.value == "(" and tok.kind == "PUNCT" and tok.value == ",":
                add_err(tok.line, tok.col, "Unexpected ',' after '('")

            # 3. Missing RHS after assignment operator before ';', ')', '}'
            if prev_tok.kind == "PUNCT" and prev_tok.value in ASSIGNMENT_OPERATORS:
                if tok.kind == "PUNCT" and tok.value in (";", ")", "}"):
                    add_err(prev_tok.line, prev_tok.col, f"Missing expression after '{prev_tok.value}'")

            # 4. 'throw ;' or 'throw }' (when throw is keyword, not obj.throw / {throw: 1} / throw())
            if prev_tok.kind == "IDENT" and prev_tok.value == "throw" and not prev_preceded_by_dot:
                if tok.kind == "PUNCT" and tok.value in (";", "}"):
                    add_err(prev_tok.line, prev_tok.col, "Missing expression after 'throw'")

        # Mark non-empty "(" when anything other than closing ")" arrives
        if not (tok.kind == "PUNCT" and tok.value == ")"):
            mark_parent_paren_non_empty()

        # Track class header depth (supports `class A extends foo() {}` and nested class expressions)
        while pending_class_depths and len(stack) < pending_class_depths[-1]:
            pending_class_depths.pop()
        if (
            prev_tok is not None
            and prev_tok.kind == "IDENT"
            and prev_tok.value == "class"
            and not prev_preceded_by_dot
            and tok.kind == "PUNCT"
            and tok.value in (":", ",", ";", ")", "}")
        ):
            if pending_class_depths and pending_class_depths[-1] == len(stack):
                pending_class_depths.pop()
        if tok.kind == "IDENT" and tok.value == "class" and not prev_was_dot:
            pending_class_depths.append(len(stack))
        elif pending_class_depths and len(stack) == pending_class_depths[-1]:
            if tok.kind == "PUNCT" and tok.value == ";":
                pending_class_depths.pop()

        # Determine if current token was preceded by '.' / '?.' or method modifier
        cur_preceded_by_dot = prev_was_dot
        cur_was_dot = tok.kind == "PUNCT" and tok.value in (".", "?.")

        cur_was_method_mod = False
        if not cur_preceded_by_dot:
            if tok.kind == "IDENT" and tok.value in METHOD_MODIFIER_KEYWORDS:
                cur_was_method_mod = True
            elif tok.kind == "PUNCT" and tok.value == "*":
                # Generator method `*catch() {}` inside object/class or after `{`/`,`/`;`
                if enclosing_brace_kind() in ("object", "class") or (
                    prev_tok is not None and prev_tok.kind == "PUNCT" and prev_tok.value in ("{", ",", ";")
                ):
                    cur_was_method_mod = True

        # Update can_start_regex based on emitted token
        if tok.kind in ("NUMBER", "STRING", "TEMPLATE_TAIL", "REGEX", "PRIVATE_IDENT"):
            can_start_regex = False
        elif tok.kind == "IDENT":
            if cur_preceded_by_dot:
                can_start_regex = False
            elif tok.value in REGEX_PREFIX_KEYWORDS:
                can_start_regex = True
            else:
                can_start_regex = False
        elif tok.kind == "PUNCT":
            if tok.value in ("++", "--", "]"):
                can_start_regex = False
            elif tok.value == ")":
                # Handled by caller after popping stack
                pass
            elif tok.value == "}":
                can_start_regex = True
            else:
                can_start_regex = True

        # Update ternary state for ':' vs '{'
        if tok.kind == "PUNCT" and tok.value == "?":
            set_current_ternary_depth(current_ternary_depth() + 1)
            colon_was_ternary = False
        elif tok.kind == "PUNCT" and tok.value == ":":
            td = current_ternary_depth()
            if td > 0:
                set_current_ternary_depth(td - 1)
                colon_was_ternary = True
            else:
                colon_was_ternary = False
        else:
            colon_was_ternary = False

        prev_prev_tok = prev_tok
        prev_tok = tok
        prev_was_dot = cur_was_dot
        prev_preceded_by_dot = cur_preceded_by_dot
        prev_was_method_mod = cur_was_method_mod

    def scan_string(quote: str) -> None:
        start_line, start_col = line, col
        advance_one()  # opening quote
        while i < n:
            ch = source[i]
            if ch == quote:
                advance_one()
                emit_token(_Token("STRING", quote, start_line, start_col))
                return
            if ch == "\\":
                advance_one()
                if i >= n:
                    add_err(start_line, start_col, f"Unterminated string literal ({quote})")
                    return
                advance_one()  # handles escaped char or line continuation (\n, \r\n, \r, \u2028, \u2029)
                continue
            if ch in ("\n", "\r"):
                add_err(start_line, start_col, f"Unterminated string literal ({quote})")
                return
            advance_one()
        add_err(start_line, start_col, f"Unterminated string literal ({quote})")

    def scan_line_comment() -> None:
        while i < n and not _is_line_terminator(source[i]):
            advance_one()

    def scan_block_comment() -> None:
        start_line, start_col = line, col
        advance_one()  # '/'
        advance_one()  # '*'
        while i < n:
            if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                advance_one()
                advance_one()
                return
            advance_one()
        add_err(start_line, start_col, "Unterminated block comment '/*'")

    def scan_regex() -> None:
        start_line, start_col = line, col
        advance_one()  # opening '/'
        in_char_class = False
        closed = False
        while i < n:
            ch = source[i]
            if _is_line_terminator(ch):
                add_err(start_line, start_col, "Unterminated regex literal")
                return
            if ch == "\\":
                advance_one()
                if i >= n or _is_line_terminator(source[i]):
                    add_err(start_line, start_col, "Unterminated escape in regex literal")
                    return
                advance_one()
                continue
            if in_char_class:
                if ch == "]":
                    in_char_class = False
                advance_one()
                continue
            if ch == "[":
                in_char_class = True
                advance_one()
                continue
            if ch == "/":
                advance_one()
                closed = True
                break
            advance_one()

        if not closed:
            add_err(start_line, start_col, "Unterminated regex literal")
            return

        # Parse and validate flags
        seen_flags: set[str] = set()
        while i < n and _is_ident_part(source[i]):
            flag_ch = source[i]
            flag_line, flag_col = line, col
            advance_one()
            if flag_ch not in VALID_REGEX_FLAGS:
                add_err(flag_line, flag_col, f"Invalid regex flag '{flag_ch}'")
            elif flag_ch in seen_flags:
                add_err(flag_line, flag_col, f"Duplicate regex flag '{flag_ch}'")
            else:
                seen_flags.add(flag_ch)

        emit_token(_Token("REGEX", "/.../", start_line, start_col))

    def scan_digit_run_with_sep(allowed: frozenset[str], num_line: int, num_col: int, label: str) -> int:
        digits = 0
        prev_sep = False
        while i < n:
            ch = source[i]
            if ch in allowed:
                digits += 1
                prev_sep = False
                advance_one()
            elif ch == "_":
                if digits == 0 or prev_sep:
                    add_err(line, col, f"Invalid numeric separator '_' in {label} literal")
                prev_sep = True
                advance_one()
            else:
                break
        if prev_sep:
            add_err(num_line, num_col, f"Trailing numeric separator '_' in {label} literal")
        return digits

    def scan_number(starts_with_dot: bool = False) -> None:
        start_line, start_col = line, col
        is_float = starts_with_dot

        if not starts_with_dot and source[i] == "0" and i + 1 < n and source[i + 1] in ("x", "X", "b", "B", "o", "O"):
            prefix = source[i + 1].lower()
            advance_one()
            advance_one()
            if prefix == "x":
                cnt = scan_digit_run_with_sep(HEX_DIGITS, start_line, start_col, "hex")
                if cnt == 0:
                    add_err(start_line, start_col, "Malformed hex numeric literal '0x'")
            elif prefix == "b":
                cnt = scan_digit_run_with_sep(BIN_DIGITS, start_line, start_col, "binary")
                if cnt == 0:
                    add_err(start_line, start_col, "Malformed binary numeric literal '0b'")
            else:
                cnt = scan_digit_run_with_sep(OCT_DIGITS, start_line, start_col, "octal")
                if cnt == 0:
                    add_err(start_line, start_col, "Malformed octal numeric literal '0o'")

            if i < n and source[i] == "n":
                advance_one()
            if i < n and (_is_ident_start(source[i]) or source[i].isdigit()):
                add_err(line, col, f"Unexpected character '{source[i]}' after numeric literal")
                advance_one()
            emit_token(_Token("NUMBER", "0" + prefix, start_line, start_col))
            return

        if not starts_with_dot:
            scan_digit_run_with_sep(DEC_DIGITS, start_line, start_col, "decimal")

        if i < n and source[i] == ".":
            is_float = True
            advance_one()
            if i < n and (source[i] in DEC_DIGITS or source[i] == "_"):
                scan_digit_run_with_sep(DEC_DIGITS, start_line, start_col, "decimal fraction")

        if i < n and source[i] in ("e", "E"):
            is_float = True
            advance_one()
            if i < n and source[i] in ("+", "-"):
                advance_one()
            exp_digits = scan_digit_run_with_sep(DEC_DIGITS, start_line, start_col, "exponent")
            if exp_digits == 0:
                add_err(start_line, start_col, "Malformed numeric exponent")

        if i < n and source[i] == "n":
            if is_float:
                add_err(line, col, "BigInt literal cannot have decimal point or exponent")
            advance_one()

        if i < n and _is_ident_start(source[i]):
            add_err(line, col, f"Unexpected identifier character '{source[i]}' after numeric literal")
            advance_one()

        emit_token(_Token("NUMBER", "0", start_line, start_col))

    def scan_unicode_ident_escape() -> bool:
        """Attempt to consume \\uXXXX or \\u{...} identifier escape. Returns True if valid."""
        esc_line, esc_col = line, col
        advance_one()  # '\'
        if i >= n or source[i] != "u":
            add_err(esc_line, esc_col, "Unexpected stray backslash '\\'")
            return False
        advance_one()  # 'u'
        if i < n and source[i] == "{":
            advance_one()
            hex_cnt = 0
            while i < n and source[i] in HEX_DIGITS:
                hex_cnt += 1
                advance_one()
            if hex_cnt == 0 or i >= n or source[i] != "}":
                add_err(esc_line, esc_col, "Malformed unicode identifier escape")
                return False
            advance_one()
            return True
        for _ in range(4):
            if i >= n or source[i] not in HEX_DIGITS:
                add_err(esc_line, esc_col, "Malformed unicode identifier escape")
                return False
            advance_one()
        return True

    def scan_identifier() -> str:
        chars: list[str] = []
        while i < n:
            ch = source[i]
            if _is_ident_part(ch):
                chars.append(ch)
                advance_one()
            elif ch == "\\":
                if not scan_unicode_ident_escape():
                    break
                chars.append("_")
            else:
                break
        return "".join(chars)

    def scan_template_chunk() -> None:
        nonlocal mode
        while i < n:
            ch = source[i]
            if ch == "`":
                t_line, t_col = line, col
                advance_one()
                if stack and stack[-1].kind == "`":
                    stack.pop()
                else:
                    add_err(t_line, t_col, "Unexpected closing '`'")
                mode = "CODE"
                emit_token(_Token("TEMPLATE_TAIL", "`", t_line, t_col))
                return
            if ch == "$" and i + 1 < n and source[i + 1] == "{":
                e_line, e_col = line, col
                advance_one()
                advance_one()
                stack.append(_DelimFrame("${", e_line, e_col))
                mode = "CODE"
                nonlocal can_start_regex
                can_start_regex = True
                return
            if ch == "\\":
                advance_one()
                if i < n:
                    advance_one()
                continue
            advance_one()
        # EOF inside template literal; unclosed '`' will be reported in EOF stack drain
        mode = "CODE"

    def infer_lbrace_kind() -> str:
        if pending_class_depths and len(stack) == pending_class_depths[-1]:
            return "class"
        if prev_tok is None:
            return "block"
        if prev_tok.kind == "PUNCT":
            if prev_tok.value in OBJECT_PREFIX_PUNCT:
                return "object"
            if prev_tok.value == ":":
                if colon_was_ternary or enclosing_brace_kind() == "object":
                    return "object"
                return "block"
            return "block"
        if prev_tok.kind == "IDENT" and not prev_preceded_by_dot:
            if prev_tok.value in OBJECT_PREFIX_KEYWORDS:
                return "object"
        return "block"

    # Optional offset-0 shebang '#!...'
    if n >= 2 and source[0] == "#" and source[1] == "!":
        scan_line_comment()

    while i < n:
        if mode == "TEMPLATE":
            scan_template_chunk()
            continue

        ch = source[i]

        if _is_whitespace(ch) or _is_line_terminator(ch):
            advance_one()
            continue

        # Comments and '/' (regex vs division)
        if ch == "/":
            if i + 1 < n and source[i + 1] == "/":
                scan_line_comment()
                continue
            if i + 1 < n and source[i + 1] == "*":
                scan_block_comment()
                continue
            if can_start_regex:
                scan_regex()
                continue
            p_line, p_col = line, col
            if i + 1 < n and source[i + 1] == "=":
                advance_one()
                advance_one()
                emit_token(_Token("PUNCT", "/=", p_line, p_col))
            else:
                advance_one()
                emit_token(_Token("PUNCT", "/", p_line, p_col))
            continue

        # Strings
        if ch in ("'", '"'):
            scan_string(ch)
            continue

        # Template literal start
        if ch == "`":
            t_line, t_col = line, col
            resolve_pending_empty_ctrl(None)
            mark_parent_paren_non_empty()
            advance_one()
            stack.append(_DelimFrame("`", t_line, t_col))
            mode = "TEMPLATE"
            continue

        # Private identifier '#ident' vs invalid '#'
        if ch == "#":
            h_line, h_col = line, col
            advance_one()
            if i < n and _is_ident_start(source[i]):
                ident = scan_identifier()
                emit_token(_Token("PRIVATE_IDENT", "#" + ident, h_line, h_col))
            else:
                add_err(h_line, h_col, "Unexpected '#' outside '#!' shebang or '#ident' private field")
            continue

        # Numeric literals starting with digit or '.digit'
        if ch in DEC_DIGITS or (ch == "." and i + 1 < n and source[i + 1] in DEC_DIGITS):
            scan_number(starts_with_dot=(ch == "."))
            continue

        # Identifiers / keywords
        if _is_ident_start(ch):
            id_line, id_col = line, col
            ident = scan_identifier()
            emit_token(_Token("IDENT", ident, id_line, id_col))
            continue

        # Unicode escape starting an identifier
        if ch == "\\":
            id_line, id_col = line, col
            if scan_unicode_ident_escape():
                rest = scan_identifier()
                emit_token(_Token("IDENT", "_" + rest, id_line, id_col))
            continue

        # Delimiters and punctuation
        p_line, p_col = line, col

        # Special '?.' check: OptionalChain only when lookahead is not a DecimalDigit
        if ch == "?" and i + 1 < n and source[i + 1] == "." and not (i + 2 < n and source[i + 2] in DEC_DIGITS):
            advance_one()
            advance_one()
            emit_token(_Token("PUNCT", "?.", p_line, p_col))
            continue

        tok4 = source[i : i + 4]
        if tok4 in PUNCT_4:
            for _ in range(4):
                advance_one()
            emit_token(_Token("PUNCT", tok4, p_line, p_col))
            continue

        tok3 = source[i : i + 3]
        if tok3 in PUNCT_3:
            for _ in range(3):
                advance_one()
            emit_token(_Token("PUNCT", tok3, p_line, p_col))
            continue

        tok2 = source[i : i + 2]
        if tok2 in PUNCT_2:
            for _ in range(2):
                advance_one()
            emit_token(_Token("PUNCT", tok2, p_line, p_col))
            continue

        if ch in PUNCT_1:
            if ch == "(":
                is_ctrl_hdr = False
                if prev_tok is not None and prev_tok.kind == "IDENT" and not prev_preceded_by_dot:
                    if prev_tok.value in CONTROL_HEADER_PAREN_KEYWORDS:
                        is_ctrl_hdr = True
                    elif (
                        prev_tok.value == "await"
                        and prev_prev_tok is not None
                        and prev_prev_tok.kind == "IDENT"
                        and prev_prev_tok.value == "for"
                    ):
                        is_ctrl_hdr = True

                ctrl_meta: Optional[tuple[str, int, int, bool, bool, Optional[str], str]] = None
                if (
                    prev_tok is not None
                    and prev_tok.kind == "IDENT"
                    and prev_tok.value in EMPTY_PAREN_CHECK_KEYWORDS
                ):
                    prev_val = prev_prev_tok.value if prev_prev_tok is not None else None
                    ctrl_meta = (
                        prev_tok.value,
                        prev_tok.line,
                        prev_tok.col,
                        prev_preceded_by_dot,
                        prev_was_method_mod,
                        prev_val,
                        enclosing_brace_kind(),
                    )

                advance_one()
                emit_token(_Token("PUNCT", "(", p_line, p_col))
                stack.append(
                    _DelimFrame(
                        "(",
                        p_line,
                        p_col,
                        is_ctrl_header=is_ctrl_hdr,
                        empty_ctrl_meta=ctrl_meta,
                    )
                )
                continue

            if ch == "[":
                advance_one()
                emit_token(_Token("PUNCT", "[", p_line, p_col))
                stack.append(_DelimFrame("[", p_line, p_col))
                continue

            if ch == "{":
                b_kind = infer_lbrace_kind()
                if b_kind == "class" and pending_class_depths and pending_class_depths[-1] == len(stack):
                    pending_class_depths.pop()
                advance_one()
                emit_token(_Token("PUNCT", "{", p_line, p_col))
                stack.append(_DelimFrame("{", p_line, p_col, brace_kind=b_kind))
                continue

            if ch in (")", "]", "}"):
                advance_one()
                if ch == "}":
                    if stack and stack[-1].kind == "${":
                        resolve_pending_empty_ctrl(None)
                        if structural and prev_tok is not None:
                            if prev_tok.kind == "PUNCT" and prev_tok.value in (".", "?."):
                                add_err(prev_tok.line, prev_tok.col, f"Trailing '{prev_tok.value}' before '}}'")
                            elif prev_tok.kind == "PUNCT" and prev_tok.value in ASSIGNMENT_OPERATORS:
                                add_err(prev_tok.line, prev_tok.col, f"Missing expression after '{prev_tok.value}'")
                        stack.pop()
                        mode = "TEMPLATE"
                        prev_was_dot = False
                        prev_preceded_by_dot = False
                        prev_was_method_mod = False
                        prev_prev_tok = prev_tok
                        prev_tok = _Token("PUNCT", "}", p_line, p_col)
                        continue

                if not stack:
                    add_err(p_line, p_col, f"Unexpected closing '{ch}'")
                    emit_token(_Token("PUNCT", ch, p_line, p_col))
                    if ch in (")", "]"):
                        can_start_regex = False
                    continue

                expected_open = {")": "(", "]": "[", "}": "{"}[ch]
                top = stack[-1]
                if top.kind != expected_open:
                    if top.kind == "${":
                        add_err(p_line, p_col, f"Mismatched closing '{ch}' (expected '}}' for '${{')")
                    elif top.kind == "`":
                        add_err(p_line, p_col, f"Mismatched closing '{ch}' inside template literal")
                    else:
                        expected_close = {"(": ")", "[": "]", "{": "}"}[top.kind]
                        add_err(
                            p_line,
                            p_col,
                            f"Mismatched delimiter: expected '{expected_close}' (opened at {top.line}:{top.col}), got '{ch}'",
                        )
                    emit_token(_Token("PUNCT", ch, p_line, p_col))
                    if ch in (")", "]"):
                        can_start_regex = False
                    continue

                popped = stack.pop()
                emit_token(_Token("PUNCT", ch, p_line, p_col))
                if ch == ")":
                    can_start_regex = popped.is_ctrl_header
                    if not popped.had_inner_token and popped.empty_ctrl_meta is not None:
                        pending_empty_ctrl = popped.empty_ctrl_meta
                elif ch == "]":
                    can_start_regex = False
                continue

            advance_one()
            emit_token(_Token("PUNCT", ch, p_line, p_col))
            continue

        # Invalid character outside strings/comments/regexes (e.g. '@', control chars, etc.)
        add_err(p_line, p_col, f"Unexpected character {ch!r}")
        advance_one()

    # EOF checks
    resolve_pending_empty_ctrl(None)
    if structural and prev_tok is not None:
        if prev_tok.kind == "PUNCT" and prev_tok.value in (".", "?."):
            add_err(prev_tok.line, prev_tok.col, f"Trailing '{prev_tok.value}' at end of file")
        elif prev_tok.kind == "PUNCT" and prev_tok.value in ASSIGNMENT_OPERATORS:
            add_err(prev_tok.line, prev_tok.col, f"Missing expression after '{prev_tok.value}' at end of file")
        elif prev_tok.kind == "IDENT" and prev_tok.value == "throw" and not prev_preceded_by_dot:
            add_err(prev_tok.line, prev_tok.col, "Missing expression after 'throw' at end of file")

    for frame in reversed(stack):
        if frame.kind == "`":
            add_err(frame.line, frame.col, "Unterminated template literal '`'")
        elif frame.kind == "${":
            add_err(frame.line, frame.col, "Unclosed template interpolation '${'")
        else:
            add_err(frame.line, frame.col, f"Unclosed delimiter '{frame.kind}'")

    return errors
