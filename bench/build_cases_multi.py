"""Go and Java cases for the patch-to-detector benchmark (same shape as the
Python cases, plus "lang"). Written for the benchmark, modeled on common
vulnerability classes and the usual shape of their fixes; not copied from
any project. Held-out variants are other spellings of the same bug and safe
code a sloppy rule would flag."""
import json
from pathlib import Path

C = []


def case(id, lang, cwe, title, ref, pre, post, pos, neg):
    C.append({"id": id, "lang": lang, "cwe": cwe, "title": title, "reference": ref, "pre": pre, "post": post,
              "variants_pos": pos, "variants_neg": neg})


def go(body, imports):
    if not imports:
        return "package main\n\n" + body
    return "package main\n\nimport (\n" + "".join(f'\t"{i}"\n' for i in imports) + ")\n\n" + body


def java(body, imports=()):
    return "".join(f"import {i};\n" for i in imports) + "\nclass C {\n" + body + "}\n"


# ------------------------------- Go ---------------------------------
case("go-tls-insecure", "go", "CWE-295", "TLS certificate verification disabled", "crypto/tls InsecureSkipVerify class",
     go("func client() *http.Client {\n\ttr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}\n\treturn &http.Client{Transport: tr}\n}\n", ["crypto/tls", "net/http"]),
     go("func client() *http.Client {\n\ttr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}\n\treturn &http.Client{Transport: tr}\n}\n", ["crypto/tls", "net/http"]),
     [go("func dial(addr string) {\n\tcfg := tls.Config{InsecureSkipVerify: true}\n\ttls.Dial(\"tcp\", addr, &cfg)\n}\n", ["crypto/tls"]),
      go("func c() *t.Config {\n\treturn &t.Config{ServerName: \"x\", InsecureSkipVerify: true}\n}\n", ["crypto/tls"]).replace('"crypto/tls"', 't "crypto/tls"')],
     [go("func c() *tls.Config {\n\treturn &tls.Config{InsecureSkipVerify: false}\n}\n", ["crypto/tls"]),
      go("func c() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS13}\n}\n", ["crypto/tls"])])

case("go-exec-shell", "go", "CWE-78", "Command run through a shell with dynamic input", "OS command injection class",
     go("func thumb(name string) error {\n\treturn exec.Command(\"sh\", \"-c\", \"convert \"+name+\" t.png\").Run()\n}\n", ["os/exec"]),
     go("func thumb(name string) error {\n\treturn exec.Command(\"convert\", name, \"t.png\").Run()\n}\n", ["os/exec"]),
     [go("func run(cmd string) {\n\texec.Command(\"sh\", \"-c\", cmd).Output()\n}\n", ["os/exec"]),
      go("func run(ctx context.Context, cmd string) {\n\texec.CommandContext(ctx, \"bash\", \"-c\", cmd).Run()\n}\n", ["context", "os/exec"]),
      go("func run(cmd string) {\n\texec.Command(\"/bin/sh\", \"-c\", cmd).Run()\n}\n", ["os/exec"])],
     [go("func run(f string) {\n\texec.Command(\"ls\", \"-la\", f).Run()\n}\n", ["os/exec"]),
      go("func run() {\n\texec.Command(\"git\", \"status\").Run()\n}\n", ["os/exec"])])

case("go-sql-sprintf", "go", "CWE-89", "SQL built with fmt.Sprintf", "SQL injection class",
     go("func find(db *sql.DB, name string) (*sql.Rows, error) {\n\treturn db.Query(fmt.Sprintf(\"SELECT * FROM users WHERE name = '%s'\", name))\n}\n", ["database/sql", "fmt"]),
     go("func find(db *sql.DB, name string) (*sql.Rows, error) {\n\treturn db.Query(\"SELECT * FROM users WHERE name = $1\", name)\n}\n", ["database/sql"]),
     [go("func del(db *sql.DB, id string) {\n\tdb.Exec(\"DELETE FROM t WHERE id = \" + id)\n}\n", ["database/sql"]),
      go("func one(db *sql.DB, id string) {\n\tdb.QueryRow(fmt.Sprintf(\"SELECT n FROM t WHERE id=%s\", id))\n}\n", ["database/sql", "fmt"]),
      go("func q(db *sql.DB, id string) {\n\tdb.Query(fmt.Sprintf(\"SELECT * FROM t WHERE id=%s\", id))\n}\n", ["database/sql", "fmt"])],
     [go("func q(db *sql.DB, id string) {\n\tdb.Query(\"SELECT * FROM t WHERE id=$1\", id)\n}\n", ["database/sql"]),
      go("func q(db *sql.DB) {\n\tdb.Exec(\"VACUUM\")\n}\n", ["database/sql"])])

case("go-math-rand-token", "go", "CWE-338", "Session token from math/rand", "Weak randomness class",
     go("func token() string {\n\tb := make([]byte, 16)\n\trand.Read(b)\n\treturn hex.EncodeToString(b)\n}\n", ["encoding/hex", "math/rand"]),
     go("func token() string {\n\tb := make([]byte, 16)\n\trand.Read(b)\n\treturn hex.EncodeToString(b)\n}\n", ["crypto/rand", "encoding/hex"]),
     [go("func key(b []byte) {\n\tmrand.Read(b)\n}\n", ["math/rand"]).replace('"math/rand"', 'mrand "math/rand"'),
      go("func otp() int {\n\treturn rand.Intn(1000000)\n}\n", ["math/rand"])],
     [go("func key(b []byte) {\n\trand.Read(b)\n}\n", ["crypto/rand"]),
      go("func pick(n int) int {\n\treturn n % 7\n}\n", [])])

case("go-md5-password", "go", "CWE-327", "MD5 used for password hashing", "Weak hash class",
     go("func hashPw(pw string) string {\n\tsum := md5.Sum([]byte(pw))\n\treturn hex.EncodeToString(sum[:])\n}\n", ["crypto/md5", "encoding/hex"]),
     go("func hashPw(pw string) string {\n\th, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)\n\treturn string(h)\n}\n", ["golang.org/x/crypto/bcrypt"]),
     [go("func h(pw []byte) {\n\tmd5.Sum(pw)\n}\n", ["crypto/md5"]),
      go("func h(pw []byte) {\n\tx := md5.New()\n\tx.Write(pw)\n}\n", ["crypto/md5"])],
     [go("func h(pw []byte) {\n\tsha256.Sum256(pw)\n}\n", ["crypto/sha256"]),
      go("func h(pw []byte) {\n\tbcrypt.GenerateFromPassword(pw, 12)\n}\n", ["golang.org/x/crypto/bcrypt"])])

case("go-http-no-timeout", "go", "CWE-400", "HTTP server without timeouts", "Slowloris / resource exhaustion class",
     go("func main() {\n\thttp.ListenAndServe(\":8080\", nil)\n}\n", ["net/http"]),
     go("func main() {\n\ts := &http.Server{Addr: \":8080\", ReadHeaderTimeout: 5 * time.Second}\n\ts.ListenAndServe()\n}\n", ["net/http", "time"]),
     [go("func serve(h http.Handler) {\n\thttp.ListenAndServe(\"0.0.0.0:80\", h)\n}\n", ["net/http"]),
      go("func serve(h http.Handler) {\n\thttp.ListenAndServeTLS(\":443\", \"c\", \"k\", h)\n}\n", ["net/http"])],
     [go("func serve(h http.Handler) {\n\ts := &http.Server{Handler: h, ReadTimeout: 10}\n\ts.ListenAndServe()\n}\n", ["net/http"]),
      go("func get(u string) {\n\thttp.Get(u)\n}\n", ["net/http"])])

case("go-text-template-html", "go", "CWE-79", "HTML rendered with text/template", "XSS class",
     go("func page(w http.ResponseWriter, name string) {\n\tt := template.Must(template.New(\"p\").Parse(\"<h1>{{.}}</h1>\"))\n\tt.Execute(w, name)\n}\n", ["net/http", "text/template"]),
     go("func page(w http.ResponseWriter, name string) {\n\tt := template.Must(template.New(\"p\").Parse(\"<h1>{{.}}</h1>\"))\n\tt.Execute(w, name)\n}\n", ["html/template", "net/http"]),
     [go("func r(w http.ResponseWriter) {\n\ttt.Must(tt.ParseFiles(\"a.html\")).Execute(w, nil)\n}\n", ["net/http", "text/template"]).replace('"text/template"', 'tt "text/template"'),
      go("func r() {\n\ttemplate.New(\"x\")\n}\n", ["text/template"])],
     [go("func r() {\n\ttemplate.New(\"x\")\n}\n", ["html/template"]),
      go("func r(w http.ResponseWriter) {\n\ttemplate.Must(template.ParseFiles(\"a.html\")).Execute(w, nil)\n}\n", ["html/template", "net/http"])])

case("go-tls-minversion", "go", "CWE-326", "TLS 1.0 allowed", "Weak protocol class",
     go("func cfg() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS10}\n}\n", ["crypto/tls"]),
     go("func cfg() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS12}\n}\n", ["crypto/tls"]),
     [go("func cfg() *tls.Config {\n\treturn &tls.Config{ServerName: \"a\", MinVersion: tls.VersionTLS10}\n}\n", ["crypto/tls"]),
      go("func cfg() tls.Config {\n\treturn tls.Config{MinVersion: tls.VersionTLS11}\n}\n", ["crypto/tls"])],
     [go("func cfg() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS13}\n}\n", ["crypto/tls"]),
      go("func cfg() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS12}\n}\n", ["crypto/tls"])])

# ------------------------------- Java -------------------------------
X = ["javax.xml.parsers.DocumentBuilderFactory", "javax.xml.parsers.DocumentBuilder", "org.w3c.dom.Document", "java.io.InputStream"]
case("java-xxe", "java", "CWE-611", "XML parser factory not hardened", "XXE class",
     java("  Document parse(InputStream in) throws Exception {\n    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n    DocumentBuilder db = dbf.newDocumentBuilder();\n    return db.parse(in);\n  }\n", X),
     java("  Document parse(InputStream in) throws Exception {\n    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n    dbf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n    DocumentBuilder db = dbf.newDocumentBuilder();\n    return db.parse(in);\n  }\n", X),
     [java("  Object p(InputStream s) throws Exception {\n    var f = DocumentBuilderFactory.newInstance();\n    f.setNamespaceAware(true);\n    return f.newDocumentBuilder().parse(s);\n  }\n", X),
      java("  Object p(InputStream s) throws Exception {\n    DocumentBuilderFactory factory = javax.xml.parsers.DocumentBuilderFactory.newInstance();\n    return factory.newDocumentBuilder().parse(s);\n  }\n", ["java.io.InputStream", "javax.xml.parsers.DocumentBuilderFactory"])],
     [java("  Object p(InputStream s) throws Exception {\n    var f = DocumentBuilderFactory.newInstance();\n    f.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n    return f.newDocumentBuilder().parse(s);\n  }\n", X),
      java("  void x() {\n    String s = \"DocumentBuilderFactory\";\n  }\n")])

case("java-deserialization", "java", "CWE-502", "ObjectInputStream without a deserialization filter", "Deserialization class",
     java("  Object read(InputStream in) throws Exception {\n    ObjectInputStream ois = new ObjectInputStream(in);\n    return ois.readObject();\n  }\n", ["java.io.InputStream", "java.io.ObjectInputStream"]),
     java("  Object read(InputStream in) throws Exception {\n    ObjectInputStream ois = new ObjectInputStream(in);\n    ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(\"com.acme.*;!*\"));\n    return ois.readObject();\n  }\n", ["java.io.InputStream", "java.io.ObjectInputFilter", "java.io.ObjectInputStream"]),
     [java("  Object r(java.net.Socket s) throws Exception {\n    var in = new ObjectInputStream(s.getInputStream());\n    return in.readObject();\n  }\n", ["java.io.ObjectInputStream"]),
      java("  Object r(byte[] b) throws Exception {\n    ObjectInputStream o = new ObjectInputStream(new java.io.ByteArrayInputStream(b));\n    Object x = o.readObject();\n    o.close();\n    return x;\n  }\n", ["java.io.ObjectInputStream"])],
     [java("  Object r(byte[] b) throws Exception {\n    ObjectInputStream o = new ObjectInputStream(new java.io.ByteArrayInputStream(b));\n    o.setObjectInputFilter(f);\n    return o.readObject();\n  }\n", ["java.io.ObjectInputStream"]),
      java("  void w(java.io.OutputStream out, Object v) throws Exception {\n    new java.io.ObjectOutputStream(out).writeObject(v);\n  }\n")])

case("java-sqli", "java", "CWE-89", "SQL built by string concatenation", "SQL injection class",
     java("  ResultSet find(Connection c, String name) throws Exception {\n    Statement st = c.createStatement();\n    return st.executeQuery(\"SELECT * FROM users WHERE name = '\" + name + \"'\");\n  }\n", ["java.sql.*"]),
     java("  ResultSet find(Connection c, String name) throws Exception {\n    PreparedStatement ps = c.prepareStatement(\"SELECT * FROM users WHERE name = ?\");\n    ps.setString(1, name);\n    return ps.executeQuery();\n  }\n", ["java.sql.*"]),
     [java("  void d(Connection c, String id) throws Exception {\n    Statement s = c.createStatement();\n    s.executeUpdate(\"DELETE FROM t WHERE id = \" + id);\n  }\n", ["java.sql.*"]),
      java("  void q(Statement st, String id) throws Exception {\n    st.executeQuery(String.format(\"SELECT * FROM t WHERE id = %s\", id));\n  }\n", ["java.sql.Statement"]),
      java("  void q(Statement st, String id) throws Exception {\n    st.execute(\"SELECT * FROM t WHERE id = \" + id);\n  }\n", ["java.sql.Statement"])],
     [java("  void q(Connection c, String id) throws Exception {\n    PreparedStatement p = c.prepareStatement(\"SELECT * FROM t WHERE id = ?\");\n    p.setString(1, id);\n    p.executeQuery();\n  }\n", ["java.sql.*"]),
      java("  void q(Statement st) throws Exception {\n    st.executeQuery(\"SELECT COUNT(*) FROM t\");\n  }\n", ["java.sql.Statement"])])

case("java-cmdi", "java", "CWE-78", "Shell command built from input", "OS command injection class",
     java("  void thumb(String f) throws Exception {\n    Runtime.getRuntime().exec(\"sh -c convert \" + f + \" t.png\");\n  }\n"),
     java("  void thumb(String f) throws Exception {\n    new ProcessBuilder(\"convert\", f, \"t.png\").start();\n  }\n"),
     [java("  void run(String c) throws Exception {\n    Runtime rt = Runtime.getRuntime();\n    rt.exec(\"bash -c \" + c);\n  }\n"),
      java("  void run(String c) throws Exception {\n    Runtime.getRuntime().exec(String.format(\"ping %s\", c));\n  }\n")],
     [java("  void run() throws Exception {\n    Runtime.getRuntime().exec(\"uptime\");\n  }\n"),
      java("  void run(String f) throws Exception {\n    new ProcessBuilder(\"ls\", f).start();\n  }\n")])

case("java-weak-digest", "java", "CWE-328", "MD5 message digest", "Weak hash class",
     java("  byte[] h(byte[] pw) throws Exception {\n    return MessageDigest.getInstance(\"MD5\").digest(pw);\n  }\n", ["java.security.MessageDigest"]),
     java("  byte[] h(byte[] pw) throws Exception {\n    return MessageDigest.getInstance(\"SHA-256\").digest(pw);\n  }\n", ["java.security.MessageDigest"]),
     [java("  void h() throws Exception {\n    MessageDigest md = MessageDigest.getInstance(\"MD5\");\n  }\n", ["java.security.MessageDigest"]),
      java("  void h() throws Exception {\n    java.security.MessageDigest.getInstance(\"SHA1\");\n  }\n")],
     [java("  void h() throws Exception {\n    MessageDigest.getInstance(\"SHA-512\");\n  }\n", ["java.security.MessageDigest"]),
      java("  void h() throws Exception {\n    MessageDigest.getInstance(\"SHA3-256\");\n  }\n", ["java.security.MessageDigest"])])

case("java-insecure-random", "java", "CWE-330", "java.util.Random for security tokens", "Weak randomness class",
     java("  String token() {\n    Random r = new Random();\n    return Long.toHexString(r.nextLong());\n  }\n", ["java.util.Random"]),
     java("  String token() {\n    SecureRandom r = new SecureRandom();\n    return Long.toHexString(r.nextLong());\n  }\n", ["java.security.SecureRandom"]),
     [java("  int otp() {\n    return new Random().nextInt(999999);\n  }\n", ["java.util.Random"]),
      java("  long k() {\n    return new java.util.Random(42).nextLong();\n  }\n")],
     [java("  int otp() {\n    return new SecureRandom().nextInt(999999);\n  }\n", ["java.security.SecureRandom"]),
      java("  int pick(int n) {\n    return n % 7;\n  }\n")])

case("java-ecb", "java", "CWE-327", "Block cipher in ECB mode", "Weak cipher mode class",
     java("  Cipher c() throws Exception {\n    return Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n  }\n", ["javax.crypto.Cipher"]),
     java("  Cipher c() throws Exception {\n    return Cipher.getInstance(\"AES/GCM/NoPadding\");\n  }\n", ["javax.crypto.Cipher"]),
     [java("  void c() throws Exception {\n    Cipher x = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n  }\n", ["javax.crypto.Cipher"]),
      java("  void c() throws Exception {\n    Cipher.getInstance(\"AES\");\n  }\n", ["javax.crypto.Cipher"])],
     [java("  void c() throws Exception {\n    Cipher.getInstance(\"AES/GCM/NoPadding\");\n  }\n", ["javax.crypto.Cipher"]),
      java("  void c() throws Exception {\n    Cipher.getInstance(\"ChaCha20-Poly1305\");\n  }\n", ["javax.crypto.Cipher"])])

case("java-hostname-verifier", "java", "CWE-297", "TLS hostname verification disabled", "Certificate validation class",
     java("  void init() {\n    HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);\n  }\n", ["javax.net.ssl.HttpsURLConnection"]),
     java("  void init() {\n  }\n", ["javax.net.ssl.HttpsURLConnection"]),
     [java("  void init(HttpsURLConnection c) {\n    c.setHostnameVerifier((h, s) -> true);\n  }\n", ["javax.net.ssl.HttpsURLConnection"]),
      java("  void init() {\n    javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier((a, b) -> true);\n  }\n")],
     [java("  void init(HttpsURLConnection c) {\n    c.setConnectTimeout(5000);\n  }\n", ["javax.net.ssl.HttpsURLConnection"]),
      java("  void init() {\n    HttpsURLConnection.getDefaultHostnameVerifier();\n  }\n", ["javax.net.ssl.HttpsURLConnection"])])

out = Path(__file__).parent / "cases"
out.mkdir(exist_ok=True)
for c in C:
    (out / f"{c['id']}.json").write_text(json.dumps(c, indent=2) + "\n")
print(f"wrote {len(C)} Go/Java cases")
