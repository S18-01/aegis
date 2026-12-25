"""Is a gated rule a general security detector, or only a regression guard for its project?

The gate proves a rule separates the vulnerable file from its fix and is quiet on a
corpus. On real fixes that is not enough: a fix that refactors code removes ordinary
calls too (Queue.add, ValueError, BytesIO.read), and a rule on those passes the gate
while saying nothing about security. So each rule gets a tier:

  general        the call is a known security sink for its language, or the rule's
                 condition is on a security-relevant parameter. Deployed fleet-wide.
  project-local  anything else. Kept as a regression guard scoped to the file path it
                 came from (catches the bug coming back, and vendored copies of the
                 same file), never run fleet-wide.
"""
from __future__ import annotations

import re

SINKS = {
    "python": [
        r"(^|\.)(os\.(system|popen|exec\w*|spawn\w*)|subprocess\.\w+|commands\.\w+|pty\.spawn)$",
        r"(^|\.)(eval|exec|compile|__import__|importlib\.import_module|execfile)$",
        r"(pickle|cPickle|dill|shelve|marshal|jsonpickle)\.\w*loads?$|yaml\.(load|load_all|unsafe_load|full_load)$|torch\.load$|joblib\.load$",
        r"(xml\.etree|lxml|xml\.dom|xml\.sax|xmlrpc|ElementTree|etree|minidom|pulldom|expatbuilder)\.\w+|XMLParser$|\.parseString$|fromstring$",
        r"(cursor\(\)|connection|session|engine|db|conn)\.(execute|executemany|executescript|raw)$|\.raw$|\.extra$|text$|RawSQL$",
        r"(requests|httpx|urllib\d?|urllib\.request|aiohttp|http\.client|urllib3|pycurl)\.\w+|urlopen$|Request$|PoolManager",
        r"hashlib\.(md5|sha1|new)$|(^|\.)random\.\w+$|Crypto\.\w+|cryptography\.\w+|ssl\.\w+|jwt\.(decode|encode)$|hmac\.\w+",
        r"(^|\.)(open|send_file|send_from_directory|safe_join|os\.path\.join|shutil\.\w+|tarfile\.\w+|zipfile\.\w+|extractall|extract)$|os\.(remove|unlink|rename|chmod|chown|makedirs|mkdir|symlink)$",
        r"(jinja2|Template|render_template_string|Markup|mark_safe|format_html|Environment)(\(\))?(\.\w+)?$|SandboxedEnvironment",
        r"(zlib|gzip|bz2|lzma)\.\w*(decompress|open)$|re\.(compile|match|search|sub|findall|fullmatch)$",
        r"(set_cookie|redirect|make_response|CORS|Attachment|HTML|weasyprint)\b|(^|\.)execute(many)?$",
        r"tempfile\.mktemp$|paramiko\.\w+|_create_unverified_context|\.run$|Flask\(\)\.run",
    ],
    "go": [
        r"^os/exec\.|syscall\.Exec|\.Command(Context)?$",
        r"^database/sql\.|\.(Query|QueryRow|Exec|QueryContext|ExecContext|Raw|Where|Order)$",
        r"^crypto/|InsecureSkipVerify|tls\.Config|x509\.|^math/rand\.|golang-jwt|jwt\.|ParseUnverified|Verify\w*$",
        r"^(path/filepath|os|io/ioutil|archive/(zip|tar))\.(Join|Clean|Open|OpenFile|Create|WriteFile|ReadFile|MkdirAll|Mkdir|Remove|RemoveAll|Rename|Chmod|Symlink|Link|Readlink|EvalSymlinks|Abs|Rel)$|archive/(zip|tar)\.",
        r"^net/http\.|^net/url\.|^net\.|Redirect$|SetCookie|Cookie\{\}|ReverseProxy|Dial",
        r"^html/template\.|^text/template\.|template\.HTML|^encoding/(xml|gob)\.|Unmarshal$|Decode$",
        r"^(compress/\w+|io)\.(NewReader|ReadAll|Copy|CopyN|LimitReader)$|^regexp\.",
        r"Perm\b|\{\}$",  # struct literals: only general when the condition is on a security field (below)
    ],
    "java": [
        r"Runtime\.exec$|ProcessBuilder|\.exec$",
        r"java\.sql\.|\.(executeQuery|executeUpdate|prepareStatement|createQuery|createNativeQuery|execute)$|JdbcTemplate|EntityManager",
        r"ObjectInputStream|XMLDecoder|readObject$|readUnshared$|XStream|ObjectMapper\.(readValue|enableDefaultTyping|activateDefaultTyping)|SnakeYAML|yaml\.Yaml|Kryo|Hessian",
        r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|SAXReader|SAXBuilder|XMLReader|Unmarshaller|setFeature$|setExpandEntityReferences",
        r"javax\.net\.ssl|TrustManager|HostnameVerifier|SSLContext|java\.security\.|javax\.crypto\.|MessageDigest|Cipher|SecureRandom|java\.util\.Random|KeyStore|Signature|Jwt|jjwt|nimbus",
        r"java\.io\.File|java\.nio\.file\.|ZipEntry|ZipFile|ZipInputStream|TarArchive|FileInputStream|FileOutputStream|getCanonicalPath|normalize$|resolve$",
        r"java\.net\.|HttpClient|RestTemplate|WebClient|URLConnection|openConnection|sendRedirect|HttpServletResponse\.(setHeader|addHeader|addCookie)|Cookie",
        r"ScriptEngine|ExpressionParser|SpelExpression|Ognl|MVEL|Velocity|Freemarker|Template|JNDI|InitialContext\.lookup|lookup$|Class\.forName|Method\.invoke|newInstance$",
        r"Pattern\.compile|\.matches$|replaceAll$|Inflater|GZIPInputStream|readAllBytes$",
        r"(Logger|Log|LOG|log)\.(debug|info|warn|error|trace)$",  # general only with a secret-looking constant (below)
    ],
}
SECURITY_FIELD = re.compile(r"(?i)verify|version|cipher|debug|host|bind|secure|httponly|samesite|insecure|perm|mode|tls|ssl|cert|auth|token|secret|password|"
                            r"credential|signature|sign|expire|max_?(size|bytes|length|depth|redirects)|limit|timeout|"
                            r"sandbox|autoescape|escape|safe|allow|trust|origin|redirect|entity|dtd|external|follow|"
                            r"url_fetcher|resolve|shell|unsafe|loader|default_typing")
DANGER_CONST = re.compile(r"(?i)\b(select|insert|update|delete)\b.*\b(from|into|set|where)\b|\b(sh|bash|cmd)\b\s+-c|<!ENTITY|\$\{jndi:")
TOO_COMMON = re.compile(r"(^|\.)(open|re\.(compile|match|search|sub|findall|fullmatch)|os\.path\.join|shutil\.\w+|"
                        r"(path/filepath|os)\.(Join|Clean|Abs|Rel|Open|ReadFile)|io\.(ReadAll|Copy)|"
                        r"java\.io\.File\.\w+|java\.nio\.file\.\w+\.\w+|resolve|normalize|matches|replaceAll|Pattern\.compile|"
                        r"net/http\.(Get|Post|NewRequest)|requests\.(get|post))$")
SECRET_CONST = re.compile(r"(?i)pass(word|wd)?|secret|token|credential|api[_-]?key|private[_-]?key|authorization|bearer|cookie")
_COMPILED = {k: [re.compile(p) for p in v] for k, v in SINKS.items()}
ALWAYS_DANGEROUS = re.compile(r"(^|\.)(os\.system|os\.popen|eval|exec|pickle\.loads?|marshal\.loads?|yaml\.load|yaml\.unsafe_load|"
                              r"hashlib\.md5|hashlib\.sha1|Runtime\.exec|ObjectInputStream|XMLDecoder|InsecureSkipVerify|"
                              r"enableDefaultTyping|activateDefaultTyping|ParseUnverified)\b")


def _calls(rule) -> list[str]:
    c = rule.get("call")
    return c if isinstance(c, list) else [c]


def _conditions(rule) -> list[tuple[str, dict]]:
    out = [(str(k), v) for k, v in (rule.get("kwargs") or {}).items()]
    out += [(f"arg{k}", v) for k, v in (rule.get("args") or {}).items()]
    if rule.get("after"):
        out.append(("after", rule["after"]))
    return out


GUARD_VOCAB = re.compile(r"(?i)realpath|abspath|normpath|commonpath|commonprefix|resolve|canonical|startswith|is_relative_to|"
                         r"secure_filename|safe_join|safe|escape|sanitiz|clean|bleach|quote|validate|verify|check|assert_|"
                         r"permission|authori[sz]|authenticat|login_required|has_perm|is_allowed|can_|require|"
                         r"limit|max|size|len$|timeout|is_safe_url|url_has_allowed_host|urlparse|ip_address|is_private|"
                         r"compare_digest|constant_time|hmac")


def tier(rule: dict, lang: str = "python") -> str:
    calls = _calls(rule)
    if rule.get("unguarded"):  # missing-guard rule: a security sink without a recognisable check
        sink = any(p.search(c) for c in calls for p in _COMPILED.get(lang, []))
        guard = any(GUARD_VOCAB.search(g) for g in rule["unguarded"]["by"])
        return "general" if sink and guard else "project-local"
    conds = _conditions(rule)
    sink = any(p.search(c) for c in calls for p in _COMPILED.get(lang, []))
    field = any(SECURITY_FIELD.search(name) for name, _ in conds if not name.startswith("arg") and name != "after") or \
        any(SECURITY_FIELD.search(str(v.get("missing_call", ""))) for name, v in conds if name == "after")
    secret_log = any(SECRET_CONST.search(" ".join(map(str, v.get("constant_in", [])))) for _, v in conds if isinstance(v, dict))
    is_log = any(re.search(r"(Logger|Log|LOG|log|logging|logger|zap|slog)\b", c) for c in calls)
    if is_log:
        return "general" if secret_log else "project-local"
    if any(c.endswith("{}") for c in calls) and lang == "go":  # struct literal: needs a security field condition
        return "general" if field else "project-local"
    danger_const = any(DANGER_CONST.search(" ".join(map(str, v.get("constant_in", [])))) for _, v in conds if isinstance(v, dict))
    if danger_const:
        return "general"
    if not conds:  # bare presence of a call: a sink generalises unless the call is everyday API
        if any(ALWAYS_DANGEROUS.search(c) for c in calls):
            return "general"
        return "general" if sink and not any(TOO_COMMON.search(c) for c in calls) else "project-local"
    if sink:
        return "general"
    return "general" if field else "project-local"
