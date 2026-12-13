#!/usr/bin/env python3
"""Pure-Python RFC 9309 robots.txt parser and matcher (supports * and $)."""

from __future__ import annotations

from dataclasses import dataclass
import re
import urllib.parse

OUR_USER_AGENT_TOKEN = "aureliab2benricher"
MAX_ROBOTS_PATTERN_LEN = 2048


@dataclass(frozen=True)
class _RobotsRule:
    allow: bool
    raw_pattern: str
    pattern_len: int
    effective_wildcard: str


def _compile_rfc9309_wildcard(raw_pattern: str) -> str:
    """Compile an RFC 9309 path pattern (`*` wildcards and trailing `$` anchor) into a collapsed wildcard string."""
    clipped = raw_pattern[:MAX_ROBOTS_PATTERN_LEN]
    anchored_end = clipped.endswith("$")
    body = clipped[:-1] if anchored_end else f"{clipped}*"
    return re.sub(r"\*+", "*", body)


def _rfc9309_wildcard_matches(effective_wildcard: str, target: str) -> bool:
    """Zero-backtracking polynomial-time RFC 9309 wildcard matcher immune to `*` ReDoS patterns."""
    p_idx = 0
    t_idx = 0
    p_len = len(effective_wildcard)
    t_len = len(target)
    star_idx = -1
    match_t_idx = 0

    while t_idx < t_len:
        if p_idx < p_len and effective_wildcard[p_idx] == target[t_idx]:
            p_idx += 1
            t_idx += 1
        elif p_idx < p_len and effective_wildcard[p_idx] == "*":
            star_idx = p_idx
            match_t_idx = t_idx
            p_idx += 1
        elif star_idx != -1:
            p_idx = star_idx + 1
            match_t_idx += 1
            t_idx = match_t_idx
        else:
            return False

    while p_idx < p_len and effective_wildcard[p_idx] == "*":
        p_idx += 1

    return p_idx == p_len


def _extract_agent_product_token(raw_agent: str) -> str:
    cleaned = raw_agent.strip().lower()
    if cleaned == "*":
        return "*"
    match = re.match(r"^[a-z0-9_-]+", cleaned)
    return match.group(0) if match else cleaned


def _normalize_target_path(path_or_url: str) -> str:
    text = (path_or_url or "").strip()
    if not text:
        return "/"
    if "://" in text:
        try:
            parsed = urllib.parse.urlparse(text)
        except ValueError:
            return "/"
        path = parsed.path or "/"
        if parsed.query:
            return f"{path}?{parsed.query}"
        return path
    return text if text.startswith("/") else f"/{text}"


class RobotsPolicy:
    """RFC 9309 compliant robots.txt matcher for secondary page paths."""

    def __init__(self, rules: tuple[_RobotsRule, ...] = (), *, allow_all: bool = False) -> None:
        self._rules = rules
        self._allow_all = allow_all

    @classmethod
    def allow_everyone(cls) -> "RobotsPolicy":
        return cls(rules=(), allow_all=True)

    @classmethod
    def parse(cls, robots_txt: str, *, user_agent_token: str = OUR_USER_AGENT_TOKEN) -> "RobotsPolicy":
        """Parse RFC 9309 robots.txt and bind the winning User-agent rule group(s)."""
        ua_tok = user_agent_token.strip().lower()
        text = (robots_txt or "").lstrip("\ufeff")

        groups: list[tuple[list[str], list[_RobotsRule]]] = []
        cur_agents: list[str] = []
        cur_rules: list[_RobotsRule] = []
        saw_rule_in_group = False

        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            field_raw, val_raw = line.split(":", 1)
            field = field_raw.strip().lower()
            val = val_raw.strip()

            if field == "user-agent":
                if saw_rule_in_group:
                    groups.append((cur_agents, cur_rules))
                    cur_agents = []
                    cur_rules = []
                    saw_rule_in_group = False
                tok = _extract_agent_product_token(val)
                if tok:
                    cur_agents.append(tok)
            elif field in ("allow", "disallow"):
                if not cur_agents:
                    continue
                saw_rule_in_group = True
                if not val:
                    continue
                pattern = val if val.startswith("/") else f"/{val}"
                cur_rules.append(
                    _RobotsRule(
                        allow=(field == "allow"),
                        raw_pattern=pattern,
                        pattern_len=len(pattern),
                        effective_wildcard=_compile_rfc9309_wildcard(pattern),
                    )
                )

        if cur_agents or cur_rules:
            groups.append((cur_agents, cur_rules))

        specific_matches: list[tuple[int, list[_RobotsRule]]] = []
        wildcard_rules: list[_RobotsRule] = []
        for agents, rules in groups:
            best_len = 0
            has_wildcard = False
            for agent in agents:
                if agent == "*":
                    has_wildcard = True
                elif agent and agent == ua_tok:
                    best_len = max(best_len, len(agent))
            if best_len > 0:
                specific_matches.append((best_len, rules))
            elif has_wildcard:
                wildcard_rules.extend(rules)

        if specific_matches:
            max_tok_len = max(length for length, _ in specific_matches)
            selected: list[_RobotsRule] = []
            for length, rules in specific_matches:
                if length == max_tok_len:
                    selected.extend(rules)
            return cls(rules=tuple(selected), allow_all=False)

        return cls(rules=tuple(wildcard_rules), allow_all=False)

    def is_allowed(self, path_or_url: str) -> bool:
        """Evaluate RFC 9309 longest-match precedence (Allow wins ties)."""
        if self._allow_all or not self._rules:
            return True
        target = _normalize_target_path(path_or_url)
        best_len = -1
        best_allow = True
        for rule in self._rules:
            if _rfc9309_wildcard_matches(rule.effective_wildcard, target):
                if rule.pattern_len > best_len:
                    best_len = rule.pattern_len
                    best_allow = rule.allow
                elif rule.pattern_len == best_len and rule.allow:
                    best_allow = True
        return best_allow
