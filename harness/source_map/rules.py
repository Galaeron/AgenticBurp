"""What counts as an input, a dangerous call and a clean-up, by language. Data only; flow.py reads it.

A rule names what this map knows. A call it does not know is neither dangerous nor clean, and the map does not say that it is."""
from __future__ import annotations

import re
from dataclasses import dataclass

# The harness's class of each kind of dangerous call (categories.CANONICAL_CATEGORIES).
SQL, SHELL, TEMPLATE, PATH, ADDRESS = "sqli", "command_injection", "ssti", "path_traversal", "ssrf"
OBJECT, REDIRECT, HTML, CODE = "deserialization", "open_redirect", "xss", "code_eval"
CLASSES = (SQL, SHELL, TEMPLATE, PATH, ADDRESS, OBJECT, REDIRECT, HTML, CODE)
ALL = frozenset(CLASSES)
WORDS = {SQL: "a database query", SHELL: "a shell command", TEMPLATE: "a template's text", PATH: "a file's path", ADDRESS: "an address the "
         "server asks", OBJECT: "an object made from data", REDIRECT: "where a redirect goes", HTML: "a page's HTML", CODE: "program code"}

QUERY, BODY, IN_PATH, COOKIE, HEADER, FILE, ANY = "query", "body", "path", "cookie", "header", "file", "any"

_PY, _JS, _JAVA, _PHP, _RUBY, _CS = "python", "js", "java", "php", "ruby", "csharp"


def _rx(*patterns: str) -> re.Pattern[str]:
    return re.compile("|".join(f"(?:{p})" for p in patterns))


# (language, the object whose parts are inputs, where they come from)
SOURCE_OBJECTS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (_PY, _rx(r"(?:flask\.|self\.|bottle\.)?request\.(?:args|GET|query_params|query|rel_url\.query)(?=$|\.)"), QUERY),
    (_PY, _rx(r"(?:flask\.|self\.)?request\.values(?=$|\.)"), ANY),
    (_PY, _rx(r"(?:flask\.|self\.|bottle\.)?request\.(?:form|POST|json|data|body|forms)(?=$|\.)"), BODY),
    (_PY, _rx(r"(?:flask\.|self\.)?request\.(?:cookies|COOKIES)(?=$|\.)"), COOKIE),
    (_PY, _rx(r"(?:flask\.|self\.)?request\.(?:headers|META)(?=$|\.)"), HEADER),
    (_PY, _rx(r"(?:flask\.|self\.)?request\.(?:files|FILES)(?=$|\.)"), FILE),
    (_PY, _rx(r"(?:flask\.)?request\.(?:view_args|path_params|match_info)(?=$|\.)", r"self\.kwargs(?=$|\.)"), IN_PATH),
    (_JS, _rx(r"(?:req|request|ctx\.request|ctx\.req)\.query(?=$|\.)", r"ctx\.query(?=$|\.)"), QUERY),
    (_JS, _rx(r"(?:req|request|ctx\.request|ctx\.req)\.(?:body|rawBody)(?=$|\.)"), BODY),
    (_JS, _rx(r"(?:req|request|ctx)\.params(?=$|\.)"), IN_PATH),
    (_JS, _rx(r"(?:req|request|ctx)\.(?:cookies|signedCookies)(?=$|\.)"), COOKIE),
    (_JS, _rx(r"(?:req|request|ctx)\.headers?(?=$|\.)"), HEADER),
    (_JS, _rx(r"(?:req|request)\.files?(?=$|\.)"), FILE),
    (_PHP, _rx(r"\$_GET(?=$|\.)"), QUERY), (_PHP, _rx(r"\$_POST(?=$|\.)"), BODY), (_PHP, _rx(r"\$_REQUEST(?=$|\.)"), ANY),
    (_PHP, _rx(r"\$_COOKIE(?=$|\.)"), COOKIE), (_PHP, _rx(r"\$_FILES(?=$|\.)"), FILE),
    (_RUBY, _rx(r"params(?=$|\.)", r"request\.(?:params|query_parameters|request_parameters)(?=$|\.)"), ANY),
    (_RUBY, _rx(r"cookies(?=$|\.)"), COOKIE), (_RUBY, _rx(r"request\.(?:headers|env)(?=$|\.)"), HEADER),
    (_CS, _rx(r"(?:(?:Http)?[Cc]ontext\.|this\.)?Request\.Query(?=$|\.)", r"[Rr]equest\.QueryString(?=$|\.)"), QUERY),
    (_CS, _rx(r"(?:(?:Http)?[Cc]ontext\.|this\.)?Request\.(?:Form|Body)(?=$|\.)"), BODY),
    (_CS, _rx(r"(?:(?:Http)?[Cc]ontext\.|this\.)?Request\.Cookies(?=$|\.)"), COOKIE),
    (_CS, _rx(r"(?:(?:Http)?[Cc]ontext\.|this\.)?Request\.Headers(?=$|\.)"), HEADER),
    (_CS, _rx(r"(?:(?:Http)?[Cc]ontext\.|this\.)?Request\.RouteValues(?=$|\.)"), IN_PATH),
)
# (language, a call that gives an input, where from); its first argument is the input's name
SOURCE_CALLS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (_PY, _rx(r"(?:flask\.)?request\.get_json$", r"(?:flask\.)?request\.get_data$", r"(?:request|self)\.get_body_argument$"), BODY),
    (_PY, _rx(r"self\.get_(?:query_)?arguments?$"), QUERY),
    (_JS, _rx(r"req\.param$"), ANY), (_JS, _rx(r"req\.(?:get|header)$"), HEADER),
    (_JAVA, _rx(r"(?i:\w*req(?:uest)?)\.getParameter(?:Values)?$"), ANY), (_JAVA, _rx(r"(?i:\w*req(?:uest)?)\.getHeaders?$"), HEADER),
    (_JAVA, _rx(r"(?i:\w*req(?:uest)?)\.get(?:QueryString)$"), QUERY),
    (_JAVA, _rx(r"(?i:\w*req(?:uest)?)\.get(?:InputStream|Reader)$"), BODY),
    (_JAVA, _rx(r"(?i:\w*req(?:uest)?)\.get(?:PathInfo|RequestURI)$"), IN_PATH),
    (_PHP, _rx(r"\$request\.(?:input|get|all|post|json|string)$", r"\$this\.request\.(?:input|get|post|getPost|getVar)$", r"request$",
               r"Request\.(?:input|get|all)$", r"Input\.(?:get|all)$"), ANY),
    (_PHP, _rx(r"\$request\.query$"), QUERY), (_PHP, _rx(r"\$request\.header$"), HEADER), (_PHP, _rx(r"\$request\.cookie$"), COOKIE),
    (_PHP, _rx(r"\$request\.route$"), IN_PATH),
)
# Methods of such an object that hand out one of its parts.
PICKS = frozenset("get getlist getAll get_all getfirst fetch require permit dig pop value input to_dict copy items TryGetValue".split())
# Attributes that are no input of the object (its size, its own methods).
NOT_INPUT = frozenset("length size keys Count count content_length ContentLength".split())

_NUMBERS = _rx(r"(?:^|\.)(?:int|float|bool|abs|len|round|ord|hash|hex)$", r"^(?:decimal\.)?Decimal$", r"(?:^|\.)UUID$", r"(?:^|\.)uuid\.UUID$",
               r"^(?:Number\.)?(?:parseInt|parseFloat)$", r"^(?:Number|Boolean|BigInt)$", r"^Math\.\w+$",
               r"^(?:Integer|Long|Double|Float|Short|Boolean|BigInteger|UUID|Enum)\.(?:parse\w+|valueOf|fromString)$",
               r"^(?:int|long|double|decimal|float|bool|Guid|DateTime|Int32|Int64)\.(?:Parse|TryParse|ParseExact)$", r"^Convert\.To(?:Int\d+|Double|Decimal|Boolean)$",
               r"^\((?i:int|integer|long|short|byte|float|double|bool|boolean|decimal)\)$", r"^(?:intval|floatval|boolval|count|strlen|is_numeric|ctype_digit)$",
               r"\.(?:to_i|to_f|size|length|count|hashCode|isEmpty)$", r"^Integer$", r"(?:^|\.)(?:md5|sha1|sha256|sha512|password_hash|hash|crc32|hexdigest)$",
               r"(?:^|\.)ObjectId$")
# (language or "", callee, the classes it ends)
CLEAN: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    ("", _NUMBERS, ALL),
    (_PY, _rx(r"(?:^|\.)(?:escape|escapejs|format_html|clean|strip_tags|conditional_escape|quoteattr|sanitize_html)$"), frozenset({HTML})),
    (_PY, _rx(r"^shlex\.(?:quote|split)$", r"^pipes\.quote$", r"(?:^|\.)list2cmdline$"), frozenset({SHELL})),
    (_PY, _rx(r"(?:^|\.)secure_filename$", r"^os\.path\.basename$", r"(?:^|\.)get_valid_filename$", r"(?:^|\.)safe_join$"), frozenset({PATH})),
    (_PY, _rx(r"(?:^|\.)(?:quote|quote_plus|urlencode|urlquote)$"), frozenset({REDIRECT, HTML, ADDRESS, PATH})),
    (_PY, _rx(r"(?:^|\.)(?:url_for|reverse)$", r"^json\.dumps$"), frozenset({REDIRECT})),
    (_PY, _rx(r"(?:^|\.)(?:escape_string|quote_ident|Identifier|Literal|quote_name)$"), frozenset({SQL})),
    (_JS, _rx(r"(?:^|\.)(?:escapeHtml|escapeHTML|sanitizeHtml|sanitize|encode|encodeHTML|escape)$", r"^(?:he|_|lodash|validator|DOMPurify|xss)\.(?:escape|encode|sanitize)$",
              r"^(?:xss|escape-html|sanitize-html|entities\.\w+)$"), frozenset({HTML})),
    (_JS, _rx(r"^encodeURI(?:Component)$"), frozenset({REDIRECT, HTML, ADDRESS, PATH})),
    (_JS, _rx(r"(?:^|\.)basename$"), frozenset({PATH})),
    (_JS, _rx(r"(?:^|\.)(?:escapeId|escape|format)$"), frozenset({SQL})),
    (_JS, _rx(r"(?:^|\.)(?:shellescape|shell-escape|quote)$"), frozenset({SHELL})),
    (_JAVA, _rx(r"(?:^|\.)(?:htmlEscape|escapeHtml\w*|forHtml\w*|encodeForHTML\w*|escapeXml\w*)$", r"(?:^|\.)Jsoup\.clean$"), frozenset({HTML})),
    (_JAVA, _rx(r"(?:^|\.)(?:FilenameUtils\.getName|getFileName|cleanPath)$"), frozenset({PATH})),
    (_JAVA, _rx(r"(?:^|\.)encodeForSQL$"), frozenset({SQL})), (_JAVA, _rx(r"^URLEncoder\.encode$"), frozenset({REDIRECT, HTML, ADDRESS, PATH})),
    (_PHP, _rx(r"^(?:htmlspecialchars|htmlentities|strip_tags|e|esc_html|esc_attr|wp_kses\w*)$"), frozenset({HTML})),
    (_PHP, _rx(r"^(?:mysqli_real_escape_string|mysql_real_escape_string|mysql_escape_string|pg_escape_\w+|addslashes|esc_sql)$",
               r"(?:^|\.)(?:real_escape_string|quote|escape_string|prepare)$"), frozenset({SQL})),
    (_PHP, _rx(r"^(?:escapeshellarg|escapeshellcmd)$"), frozenset({SHELL})), (_PHP, _rx(r"^(?:basename|sanitize_file_name)$"), frozenset({PATH})),
    (_PHP, _rx(r"^(?:urlencode|rawurlencode|http_build_query)$"), frozenset({REDIRECT, HTML, ADDRESS, PATH})),
    (_PHP, _rx(r"^json_encode$"), frozenset({SQL, REDIRECT})),
    (_RUBY, _rx(r"(?:^|\.)(?:h|html_escape|escapeHTML|sanitize|strip_tags|escape_html)$"), frozenset({HTML})),
    (_RUBY, _rx(r"(?:^|\.)(?:shellescape|shelljoin)$", r"^Shellwords\.escape$"), frozenset({SHELL})),
    (_RUBY, _rx(r"^File\.basename$"), frozenset({PATH})),
    (_RUBY, _rx(r"(?:^|\.)(?:sanitize_sql\w*|quote|quote_column_name|sanitize_sql_like)$"), frozenset({SQL})),
    (_RUBY, _rx(r"^(?:CGI|ERB::Util|ERB\.Util|URI)\.(?:escape|url_encode|encode_www_form_component)$"), frozenset({REDIRECT, HTML, ADDRESS, PATH})),
    (_CS, _rx(r"(?:^|\.)(?:HtmlEncode|JavaScriptStringEncode)$"), frozenset({HTML})),
    (_CS, _rx(r"(?:^|\.)Path\.GetFileName(?:WithoutExtension)?$"), frozenset({PATH})),
    (_CS, _rx(r"(?:^|\.)(?:UrlEncode|EscapeDataString)$"), frozenset({REDIRECT, HTML, ADDRESS, PATH})),
)

# Calls that hand on what they are given: text work, containers, decoding.
PASSES = frozenset("""str string String unicode bytes repr format strip lstrip rstrip trim ltrim rtrim lower upper title capitalize toLowerCase
toUpperCase ToLower ToUpper Trim downcase upcase replace replaceAll Replace str_replace preg_replace gsub sub tr encode decode b64decode b64encode
urlsafe_b64decode unhexlify fromhex base64_decode decode64 unquote unquote_plus decodeURIComponent decodeURI urldecode rawurldecode atob toString
to_s to_sym concat Concat join Join implode split Split explode slice substring substr Substring splitlines partition rpartition items values
sprintf vsprintf printf loads parse json_decode safe_load read readlines getvalue load_json toJSON to_json stringify dumps json_encode list tuple dict
set sorted reversed array Array from of push append add insert putAll put extend merge assign Object map filter reduce flat
abspath realpath normpath resolve normalize expanduser joinpath Path PurePath File Paths Combine GetFullPath toRealPath toAbsolutePath fspath expand_path
get getOrDefault orElse valueOf intern stripslashes nl2br html_entity_decode htmlspecialchars_decode URI URL Uri urljoin create of_str
text cast Buffer getBytes GetBytes GetString asString to_str presence chomp first last pop shift then unwrap copy deepcopy clone html_safe
SafeString Markup StringBuilder StringBuffer insert Append ToString format_map Format formatted StringValues FirstOrDefault toArray collect stream
getOriginalFilename getName getValue getInputStream read_text getClientOriginalName original_filename original_name
<sequence>""".split())
# ... whose result is the full path, so that a look at how it begins says something.
RESOLVES = frozenset("abspath realpath normpath resolve normalize GetFullPath toRealPath getCanonicalPath expand_path".split())


@dataclass(frozen=True)
class Danger:
    """A call that must not get an input as it came. `at`: its dangerous arguments, by place, keyword or "base" (the object
    the call is made on), "all" for every one. `needs`: what must hold for the call to be one (flow._needs)."""
    kind: str
    language: str
    callee: re.Pattern[str]
    at: tuple[int | str, ...] = (0,)
    needs: str = ""


def _d(kind: str, language: str, *patterns: str, at: tuple[int | str, ...] = (0,), needs: str = "") -> Danger:
    return Danger(kind, language, _rx(*patterns), at, needs)


DANGERS: tuple[Danger, ...] = (
    # Python
    _d(SQL, _PY, r"(?:^|\.)(?:execute|executemany|executescript|mogrify|read_sql(?:_query)?|query|exec_driver_sql|fetch|fetchrow|fetch_all|fetch_one|fetchval)$",
       at=(0, "sql", "query", "statement"), needs="sql"),
    _d(SQL, _PY, r"(?:^|\.)objects(?:\.\w+|\(\))*\.raw$", r"(?:^|\.)RawSQL$", r"^(?:sqlalchemy\.(?:sql\.)?(?:expression\.)?)?text$", r"(?:^|\.)literal_column$",
       at=(0, "sql", "raw_query"), needs="strung"),
    _d(SQL, _PY, r"(?:^|\.)extra$", at=("where", "select", "tables", "order_by"), needs="strung"),
    _d(SHELL, _PY, r"^os\.(?:system|popen)$", r"^commands\.getoutput$", r"^subprocess\.get(?:status)?output$", r"(?:^|\.)create_subprocess_shell$", at=(0, "cmd", "command")),
    _d(SHELL, _PY, r"^subprocess\.(?:run|call|check_call|check_output|Popen)$", at=(0, "args"), needs="shell"),
    _d(SHELL, _PY, r"(?:^|\.)exec_command$"),
    _d(CODE, _PY, r"^(?:builtins\.)?(?:eval|exec|compile)$", r"^(?:__import__|importlib\.import_module)$"),
    _d(TEMPLATE, _PY, r"(?:^|\.)render_template_string$", r"^jinja2\.(?:Template|environment\.Template)$", r"^Template$", r"(?:^|\.)from_string$", r"^mako\.template\.Template$",
       r"^django\.template\.Template$", r"^bottle\.(?:template|SimpleTemplate)$", at=(0, "source", "text")),
    _d(PATH, _PY, r"^(?:io\.|codecs\.|aiofiles\.|builtins\.)?open$", r"^os\.(?:remove|unlink|listdir|scandir|rmdir|mkdir|makedirs|rename|open|stat)$", r"^shutil\.\w+$",
       r"(?:^|\.)send_file$", r"(?:^|\.)FileResponse$", r"^zipfile\.ZipFile$", r"^tarfile\.open$", at=(0, 1, "path", "file", "filename", "path_or_file"), needs="path"),
    _d(PATH, _PY, r"(?:^|\.)(?:read_text|read_bytes|write_text|write_bytes|unlink|iterdir)$", at=("base",)),
    _d(ADDRESS, _PY, r"^(?:requests|httpx)(?:\.(?:Session|Client|AsyncClient)(?:\(\))?)?\.(?:get|post|put|patch|delete|head|options)$",
       r"^aiohttp\.ClientSession\(\)\.(?:get|post|put)$", r"^(?:urllib\.request|urllib2|urllib)\.(?:urlopen|Request|urlretrieve)$", r"^(?:urlopen|urlretrieve)$",
       r"^pycurl\.\w+$", at=(0, "url")),
    _d(ADDRESS, _PY, r"^(?:requests|httpx)(?:\.(?:Session|Client|AsyncClient)(?:\(\))?)?\.(?:request|stream)$", at=(1, "url")),
    _d(OBJECT, _PY, r"^(?:c?[pP]ickle|_pickle|dill|cloudpickle|marshal)\.loads?$", r"^jsonpickle\.decode$", r"^(?:c?[pP]ickle|dill)\.Unpickler$", r"^yaml\.(?:unsafe_load|full_load)(?:_all)?$",
       r"^shelve\.open$", r"^(?:pandas|pd)\.read_pickle$"),
    _d(OBJECT, _PY, r"^yaml\.load(?:_all)?$", needs="unsafe loader"),
    _d(REDIRECT, _PY, r"^(?:flask\.|django\.shortcuts\.|bottle\.|starlette\.responses\.|fastapi\.responses\.)?redirect$", r"(?:^|\.)HttpResponse(?:Permanent)?Redirect$",
       r"(?:^|\.)RedirectResponse$", r"^self\.redirect$", at=(0, "location", "url", "to")),
    _d(HTML, _PY, r"(?:^|\.)(?:Markup|mark_safe|SafeString|HTMLResponse)$", at=(0, "content")),
    _d(HTML, _PY, r"(?:^|\.)(?:HttpResponse|make_response)$", r"^self\.write$", at=(0, "content"), needs="html"),
    # JavaScript and TypeScript
    _d(SQL, _JS, r"(?:^|\.)(?:query|execute|raw|run|all|get|each|exec|prepare|unsafe|any|one|none|many|oneOrNone|manyOrNone|whereRaw|orderByRaw|havingRaw|\$queryRawUnsafe|"
       r"\$executeRawUnsafe)$", at=(0, "sql", "text"), needs="sql"),
    _d(SQL, _JS, r"(?:^|\.)(?:whereRaw|orderByRaw|havingRaw|\$queryRawUnsafe|\$executeRawUnsafe)$", r"(?:^|\.)sequelize\.(?:query|literal)$", r"(?:^|\.)knex\.raw$", needs="strung"),
    _d(SHELL, _JS, r"^child_process\.(?:exec|execSync)$", r"^(?:shelljs|shell)\.exec$"),
    _d(SHELL, _JS, r"^child_process\.(?:spawn|spawnSync|execFile|execFileSync)$", at=(0, 1), needs="shell"),
    _d(CODE, _JS, r"^eval$", r"^new Function$", r"^Function$", r"^vm\.(?:runIn\w+|compileFunction)$", r"^new vm\.Script$", r"^(?:safe-eval|static-eval|vm2)$", at=("all",)),
    _d(TEMPLATE, _JS, r"^(?:ejs|pug|jade|handlebars|Handlebars|nunjucks|mustache|Mustache|swig|doT|dot|_|lodash)\.(?:render|compile|renderString|template)$", needs="direct"),
    _d(PATH, _JS, r"^(?:fs|fs\.promises|fsPromises|fs-extra|fs/promises|fse)\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|unlink|unlinkSync|"
       r"readdir|readdirSync|appendFile|rm|rmSync|stat|access|open|rename)$", r"(?:^|\.)(?:sendFile|sendfile|download)$", r"^require$", needs="path"),
    _d(ADDRESS, _JS, r"^(?:axios|node-fetch|fetch|request|got|needle|superagent|undici|request-promise(?:-native)?)(?:\.(?:get|post|put|patch|delete|head|request|fetch|stream|jar))?$",
       r"^https?\.(?:get|request)$", at=(0, "url", "uri", "host", "hostname")),
    _d(OBJECT, _JS, r"(?:^|\.)unserialize$", r"^(?:node-serialize|serialize-to-js|funcster)\.\w+$"),
    _d(REDIRECT, _JS, r"(?:^|\.)redirect$", at=(0, 1)),
    _d(HTML, _JS, r"^(?:res|response|reply)(?:\.\w+|\(\))*\.(?:send|end|write)$", needs="html"),
    # Java
    _d(SQL, _JAVA, r"(?:^|\.)(?:executeQuery|executeUpdate|executeLargeUpdate|addBatch|prepareStatement|prepareCall|createNativeQuery|createQuery|createSQLQuery|queryForList|"
       r"queryForObject|queryForMap|queryForRowSet|batchUpdate)$", needs="strung"),
    _d(SQL, _JAVA, r"(?:^|\.)(?:execute|query|update)$", needs="sql"),
    _d(SHELL, _JAVA, r"(?:^|\.)getRuntime\(\)\.exec$", r"^(?:rt|runtime|r|Runtime\(\))\.exec$"),
    _d(SHELL, _JAVA, r"^new (?:java\.lang\.)?ProcessBuilder$", r"^(?:pb|processBuilder|ProcessBuilder\(\))\.command$", at=("all",), needs="shell"),
    _d(CODE, _JAVA, r"(?:^|\.)parseExpression$", r"(?i:\w*engine|ScriptEngine\(\))\.eval$", r"(?:^|\.)(?:MVEL|Ognl)\.\w+$", r"^new GroovyShell\(\)\.evaluate$", r"^Class\.forName$"),
    _d(TEMPLATE, _JAVA, r"^Velocity\.evaluate$", r"(?:^|\.)velocityEngine\.evaluate$", r"^new (?:freemarker\.template\.)?Template$", r"(?:^|\.)templateEngine\.process$", at=("all",), needs="strung"),
    _d(PATH, _JAVA, r"^new (?:java\.io\.)?(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|FileSystemResource|UrlResource)$",
       r"^Files\.\w+$", r"^(?:Paths\.get|Path\.of)$", r"(?:^|\.)getResourceAsStream$", at=(0, 1), needs="path"),
    _d(ADDRESS, _JAVA, r"^new (?:java\.net\.)?URL$", r"(?i:\w*resttemplate|RestTemplate\(\))\.\w+$", r"^new Http(?:Get|Post|Put)$", r"^URI\.create$", r"(?:^|\.)Jsoup\.connect$",
       r"(?:^|\.)webClient(?:\.\w+|\(\))*\.uri$"),
    _d(OBJECT, _JAVA, r"^new (?:java\.io\.)?ObjectInputStream$", r"^new (?:java\.beans\.)?XMLDecoder$", r"(?i:\w*xstream|XStream\(\))\.fromXML$", r"(?i:yaml|new Yaml\(\)|Yaml\(\))\.load(?:As)?$",
       r"(?:^|\.)SerializationUtils\.deserialize$"),
    _d(REDIRECT, _JAVA, r"(?:^|\.)sendRedirect$", r"^new (?:\w+\.)*RedirectView$"),
    _d(HTML, _JAVA, r"(?:^|\.)getWriter\(\)\.(?:print|println|write|append|printf|format)$", r"^(?:out|writer|pw|PrintWriter\(\))\.(?:print|println|write|append|printf)$",
       r"(?:^|\.)getOutputStream\(\)\.print\w*$", at=("all",), needs="html"),
    # PHP
    _d(SQL, _PHP, r"^(?:mysqli_query|mysqli_multi_query|mysqli_prepare|pg_query|mysqli_real_query|sqlsrv_query|db2_exec|odbc_exec)$", at=(0, 1), needs="strung"),
    _d(SQL, _PHP, r"^(?:mysql_query|sqlite_query|mysql_db_query)$", needs="strung"),
    _d(SQL, _PHP, r"(?:^|\.)(?:query|exec|prepare|multi_query|real_query|querySingle|get_results|get_row|get_var|createQuery|createNativeQuery|executeQuery|fetchAll)$", needs="sql"),
    _d(SQL, _PHP, r"^DB\.(?:select|insert|update|delete|statement|unprepared|raw|affectingStatement|selectOne)$", r"(?:^|\.)(?:whereRaw|orWhereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw|"
       r"fromRaw)$", needs="strung"),
    _d(SHELL, _PHP, r"^(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|`)$"),
    _d(CODE, _PHP, r"^(?:eval|assert|create_function|call_user_func(?:_array)?)$"),
    _d(TEMPLATE, _PHP, r"(?:^|\.)(?:createTemplate|renderString)$", r"^Blade\.(?:render|compileString)$", r"(?i:\$smarty)\.(?:display|fetch)$"),
    _d(PATH, _PHP, r"^(?:include|include_once|require|require_once|fopen|file_get_contents|file_put_contents|readfile|file|unlink|opendir|scandir|copy|rename|highlight_file|show_source|"
       r"parse_ini_file|simplexml_load_file)$", r"^Storage\.(?:get|download|delete|put)$", r"^response\(\)\.(?:download|file)$", needs="path"),
    _d(ADDRESS, _PHP, r"^(?:curl_init|file_get_contents|fopen|get_headers|fsockopen|getimagesize)$", r"^Http\.(?:get|post|put)$", needs="address"),
    _d(ADDRESS, _PHP, r"^curl_setopt$", at=(2,), needs="curl"),
    _d(OBJECT, _PHP, r"^unserialize$", needs="unserialize"),
    _d(REDIRECT, _PHP, r"^(?:redirect|wp_redirect)$", r"^redirect\(\)\.(?:to|away)$", r"^Redirect\.(?:to|away)$", r"(?:^|\.)redirect$"),
    _d(REDIRECT, _PHP, r"^header$", needs="location"),
    _d(HTML, _PHP, r"^(?:echo|print|printf|die|exit|print_r|var_dump)$", at=("all",)),
    # Ruby
    _d(SQL, _RUBY, r"(?:^|\.)(?:where|not|find_by_sql|having|order|group|joins|from|select|pluck|exists\?|count_by_sql|reorder|update_all|delete_all|destroy_all|execute|exec_query|"
       r"select_all|select_value|calculate|lock)$", needs="built"),
    _d(SHELL, _RUBY, r"^(?:Kernel\.)?(?:system|exec|spawn|`)$", r"^IO\.popen$", r"^Open3\.\w+$", r"^PTY\.spawn$"),
    _d(CODE, _RUBY, r"^(?:Kernel\.)?eval$", r"\.(?:instance_eval|class_eval|module_eval|constantize|safe_constantize)$", r"(?:^|\.)(?:send|public_send|__send__)$", at=(0, "base"), needs="code"),
    _d(TEMPLATE, _RUBY, r"^ERB\.new$", r"^(?:Liquid\.Template\.parse|Haml\.Engine\.new|Slim\.Template\.new|Tilt\.\w+)$"),
    _d(TEMPLATE, _RUBY, r"^render$", at=("inline",)),
    _d(PATH, _RUBY, r"^(?:File|IO|Dir|FileUtils)\.(?:open|new|read|readlines|binread|write|binwrite|delete|unlink|foreach|glob|entries|children|rm\w*|cp\w*|mv|mkdir\w*)$", r"^Pathname\.new$", r"(?:^|\.)(?:send_file)$", needs="path"),
    _d(PATH, _RUBY, r"^render$", at=("file",)),
    _d(ADDRESS, _RUBY, r"^(?:Net::HTTP|Net\.HTTP|HTTParty|Faraday|RestClient|Excon|HTTP|Typhoeus)\.(?:get|post|put|get_response|new|start|post_form)$", r"^URI\.open$", r"^open$"),
    _d(OBJECT, _RUBY, r"^(?:Marshal|YAML|Psych)\.(?:load|unsafe_load|restore)$", r"^Oj\.(?:load|object_load)$"),
    _d(REDIRECT, _RUBY, r"^redirect_to$", needs="direct"),
    _d(HTML, _RUBY, r"^(?:raw|concat)$"), _d(HTML, _RUBY, r"\.html_safe$", at=("base",)), _d(HTML, _RUBY, r"^render$", at=("html",), needs="html"),
    # C#
    _d(SQL, _CS, r"^new (?:\w+\.)*(?:Sql|MySql|Npgsql|Sqlite|SQLite|OleDb|Odbc|Oracle)Command$", r"(?:^|\.)(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?|ExecuteSqlCommand|SqlQueryRaw|SqlQuery)$",
       r"^new (?:\w+\.)*SqlDataAdapter$", r"^=.*\.CommandText$", needs="strung"),
    _d(SQL, _CS, r"(?:^|\.)(?:Query|QueryAsync|QueryFirst\w*|QuerySingle\w*|Execute|ExecuteAsync|ExecuteScalar\w*)$", needs="sql"),
    _d(SHELL, _CS, r"(?:^|\.)Process\.Start$", r"^new (?:\w+\.)*ProcessStartInfo$", at=(0, 1, "Arguments", "FileName")),
    _d(SHELL, _CS, r"^=.*\.Arguments$"),
    _d(CODE, _CS, r"(?:^|\.)CSharpScript\.\w+$"),
    _d(PATH, _CS, r"^(?:System\.IO\.)?(?:File|Directory)\.\w+$", r"^new (?:\w+\.)*(?:FileStream|StreamReader|StreamWriter|FileInfo)$", r"(?:^|\.)PhysicalFile$", needs="path"),
    _d(ADDRESS, _CS, r"(?i:\w*client|HttpClient\(\))\.(?:Get\w*Async|PostAsync|PutAsync|DownloadString\w*|DownloadData\w*|OpenRead\w*)$", r"^(?:Http)?WebRequest\.Create(?:Http)?$", r"^new HttpRequestMessage$",
       at=(0, 1)),
    _d(OBJECT, _CS, r"(?:BinaryFormatter|SoapFormatter|LosFormatter|NetDataContractSerializer|ObjectStateFormatter)\(\)\.Deserialize$", r"(?i:\w*formatter)\.Deserialize$"),
    _d(REDIRECT, _CS, r"(?:^|\.)Redirect(?:Permanent)?$", r"^new RedirectResult$"),
    _d(HTML, _CS, r"(?:^|\.)Html\.Raw$", r"^new HtmlString$", r"(?:^|\.)Response\.Write(?:Async)?$"),
    _d(HTML, _CS, r"(?:^|\.)Content$", needs="html type"),
)

SQL_WORDS = re.compile(r"(?i)\b(?:select\b.{0,400}\bfrom|insert\s+into|update\b.{0,200}\bset|delete\s+from|where\b|order\s+by|union\b|drop\s+table|exec(?:ute)?\s+\w)", re.DOTALL)
FIXED_ORIGIN = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://[^/?#\\]+[/?#]")
FIXED_LOCAL = re.compile(r"^/[^/\\]|^[?#]")

# Conditions that decide which values go on.
LISTED = _rx(r"(?:^|\.)(?:includes|contains|Contains|has|include\?|member\?|containsKey|ContainsKey|hasOwnProperty|anyMatch|key\?|has_key)$", r"^(?:in_array|array_key_exists|isset_in)$")
SHAPED = _rx(r"(?:^|\.)(?:isdigit|isnumeric|isdecimal|isalnum|isalpha|isidentifier|is_integer)$", r"^(?:is_numeric|ctype_digit|ctype_alnum|ctype_alpha|is_int)$",
             r"(?:^|\.)(?:isInt|isNumeric|isUUID|isAlphanumeric|isInteger|isNumber)$", r"^StringUtils\.(?:isNumeric|isAlphanumeric)$")
MATCHES = _rx(r"(?:^|\.)(?:match|fullmatch|test|matches|IsMatch|match\?)$", r"^preg_match$")
SAFE_ADDRESS = _rx(r"(?:^|\.)(?:url_has_allowed_host_and_scheme|is_safe_url|IsLocalUrl|url_is_safe|isSafeRedirect)$")
STARTS = _rx(r"(?:^|\.)(?:startswith|startsWith|StartsWith|start_with\?|is_relative_to)$", r"^(?:str_starts_with)$")
CHECKS = re.compile(r"(?i)(?:^|[._])(?:is_?|has_?|check|valid|verify|allow|safe|sanit|assert|ensure|permitted|legal)")
# One class of plain signs, repeated, from the start to the end: what matches it holds no sign that an attack needs.
PLAIN_PATTERN = re.compile(r"^(?:\^|\\A)?\(?(?:\[(?:\\?[\w-]|\\[wd]|_)+\]|\\[wd])(?:[+*]|\{\d+(?:,\d*)?\})\)?(?:\$|\\z|\\Z)?$")

# Raw output in a template: the name in it is not escaped.
RAW_OUTPUT = _rx(r"\{\{-?\s*(?P<jinja>\w[\w.]*)[^{}]{0,80}\|\s*(?:safe|raw)\b", r"<%-\s*(?P<ejs>\w[\w.]*)", r"\{\{\{\s*(?P<bars>\w[\w.]*)", r"\{!!\s*\$(?P<blade>\w+)",
                 r"<%=\s*(?:raw\s+)?@(?P<erb>\w+)[^%]{0,40}(?:\.html_safe)", r"<%==?\s*raw[ (]+@?(?P<erb2>\w+)", r"@Html\.Raw\((?:Model|ViewBag)\.(?P<razor>\w+)")
RENDERS = _rx(r"(?:^|\.)render_template$", r"^(?:django\.shortcuts\.)?render$", r"^(?:res|response|reply)(?:\.\w+|\(\))*\.(?:render|view)$", r"^view$", r"(?:^|\.)TemplateResponse$")

