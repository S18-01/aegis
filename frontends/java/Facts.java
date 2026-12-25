// variantry-java-facts: parse Java with the JDK's own compiler front end (no
// dependencies) and print Variantry call facts as JSON lines, in the same shape as
// the Go and Python front ends.
//
//   java frontends/java/Facts.java File.java [File.java ...]
//
// Callees are qualified through imports (java.lang implicit). Receivers are
// typed by their declared type (`Statement st` -> java.sql.Statement), by
// `new T(...)` (-> T), or by the call that produced them (`f()` -> "f()").
// Arguments are classified constant / formatted (string concatenation with a
// non-constant, String.format) / dynamic, and tainted when reached from a
// method parameter or a request/env/argv source.
import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.net.URI;
import java.nio.file.*;
import java.util.*;

public class Facts {
    static final Set<String> JAVA_LANG = Set.of("Runtime", "String", "System", "ProcessBuilder", "Class", "Thread",
            "Integer", "Long", "Math", "Object", "StringBuilder", "ClassLoader", "Process");
    static final List<String> SOURCE_SUFFIX = List.of(".getParameter", ".getHeader", ".getQueryString",
            ".getInputStream", ".getReader", ".getCookies", ".getRequestURI", "System.getenv", "System.getProperty");

    static String esc(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> { if (c < 0x20) b.append(String.format("\\u%04x", (int) c)); else b.append(c); }
            }
        }
        return b.append('"').toString();
    }

    record Val(boolean isConst, Object cst, String name, boolean formatted, boolean tainted) {
        String json() {
            List<String> p = new ArrayList<>();
            if (isConst) {
                p.add("\"is_const\":true");
                p.add("\"const\":" + (cst == null ? "null" : cst instanceof String s ? esc(s)
                        : cst instanceof Character ch ? esc(String.valueOf(ch)) : String.valueOf(cst)));
            }
            if (name != null) p.add("\"name\":" + esc(name));
            if (formatted) p.add("\"formatted\":true");
            if (tainted) p.add("\"tainted\":true");
            return "{" + String.join(",", p) + "}";
        }
    }

    static class Unit {
        final CompilationUnitTree cu;
        final String file, src;
        final Map<String, String> imports = new HashMap<>();
        final List<String> wildcards = new ArrayList<>();
        final StringBuilder out = new StringBuilder();
        final Map<String, Object> fieldConsts = new HashMap<>();
        SourcePositions sp;
        String curFunc = "?";
        final Map<String, String> fieldTypes = new HashMap<>();

        Unit(CompilationUnitTree cu, String file, String src) {
            this.cu = cu; this.file = file; this.src = src;
            for (ImportTree im : cu.getImports()) {
                if (im.isStatic()) continue;
                String q = im.getQualifiedIdentifier().toString();
                if (q.endsWith(".*")) wildcards.add(q.substring(0, q.length() - 2));
                else imports.put(q.substring(q.lastIndexOf('.') + 1), q);
            }
        }

        String type(String simple) {
            if (imports.containsKey(simple)) return imports.get(simple);
            if (JAVA_LANG.contains(simple)) return "java.lang." + simple;
            for (String w : wildcards) { // resolve wildcard imports against the JDK itself
                try { Class.forName(w + "." + simple, false, ClassLoader.getSystemClassLoader()); return w + "." + simple; }
                catch (Throwable ignored) { }
            }
            if (wildcards.size() == 1 && !simple.isEmpty() && Character.isUpperCase(simple.charAt(0)))
                return wildcards.get(0) + "." + simple;
            return simple;
        }

        String typeOf(Tree t) {
            if (t == null) return null;
            return switch (t.getKind()) {
                case IDENTIFIER -> type(((IdentifierTree) t).getName().toString());
                case MEMBER_SELECT -> t.toString();
                case PARAMETERIZED_TYPE -> typeOf(((ParameterizedTypeTree) t).getType());
                default -> null;
            };
        }
    }

    static class Scope {
        final Map<String, String> types = new HashMap<>();
        final Set<String> tainted = new HashSet<>();
        final Map<String, List<String>> later = new HashMap<>();
        final Map<Tree, String> boundOf = new IdentityHashMap<>();
        final Map<String, Object> consts = new HashMap<>();
    }

    static String callee(Unit u, Scope s, ExpressionTree fn) {
        if (fn instanceof IdentifierTree id) { // same-class method
            String cur = u.curFunc;
            return (cur.contains(".") ? cur.substring(0, cur.indexOf('.')) + "." : "") + id.getName();
        }
        if (fn instanceof MemberSelectTree ms) {
            String m = ms.getIdentifier().toString();
            ExpressionTree r = ms.getExpression();
            String base = recvType(u, s, r);
            return base + "." + m;
        }
        return fn.toString();
    }

    static String recvType(Unit u, Scope s, ExpressionTree r) {
        if (r instanceof IdentifierTree id) {
            String n = id.getName().toString();
            if (s.types.containsKey(n)) return s.types.get(n);
            if (!n.isEmpty() && Character.isUpperCase(n.charAt(0))) return u.type(n);
            return n;
        }
        if (r instanceof MethodInvocationTree mi) return callee(u, s, mi.getMethodSelect()) + "()";
        if (r instanceof NewClassTree nc) return u.typeOf(nc.getIdentifier());
        if (r instanceof ParenthesizedTree p) return recvType(u, s, p.getExpression());
        if (r instanceof MemberSelectTree ms) return r.toString();
        return r.toString();
    }

    static Set<String> names(Tree t) {
        Set<String> out = new HashSet<>();
        new TreeScanner<Void, Void>() {
            @Override public Void visitIdentifier(IdentifierTree id, Void v) { out.add(id.getName().toString()); return null; }
        }.scan(t, null);
        return out;
    }

    static boolean hasSource(Unit u, Scope s, Tree t) {
        boolean[] f = {false};
        new TreeScanner<Void, Void>() {
            @Override public Void visitMethodInvocation(MethodInvocationTree mi, Void v) {
                String c = callee(u, s, mi.getMethodSelect());
                for (String suf : SOURCE_SUFFIX) if (c.endsWith(suf)) f[0] = true;
                return super.visitMethodInvocation(mi, v);
            }
        }.scan(t, null);
        return f[0];
    }

    static boolean stringy(ExpressionTree e) {
        if (e instanceof LiteralTree l) return l.getValue() instanceof String;
        if (e instanceof BinaryTree b && b.getKind() == Tree.Kind.PLUS) return stringy(b.getLeftOperand()) || stringy(b.getRightOperand());
        return false;
    }

    static boolean allConst(ExpressionTree e) {
        if (e instanceof LiteralTree) return true;
        if (e instanceof BinaryTree b) return allConst(b.getLeftOperand()) && allConst(b.getRightOperand());
        if (e instanceof ParenthesizedTree p) return allConst(p.getExpression());
        return false;
    }

    static Val value(Unit u, Scope s, ExpressionTree e) {
        if (e instanceof LiteralTree l) return new Val(true, l.getValue(), null, false, false);
        if (e instanceof IdentifierTree id && !s.tainted.contains(id.getName().toString())
                && s.consts.containsKey(id.getName().toString()))
            return new Val(true, s.consts.get(id.getName().toString()), null, false, false);
        if (e instanceof ParenthesizedTree p) return value(u, s, p.getExpression());
        boolean tainted = hasSource(u, s, e);
        for (String n : names(e)) if (s.tainted.contains(n)) tainted = true;
        boolean formatted = false;
        String name = null;
        if (e instanceof BinaryTree b && b.getKind() == Tree.Kind.PLUS && stringy(b)) formatted = !allConst(b);
        if (e instanceof MethodInvocationTree mi) {
            String c = callee(u, s, mi.getMethodSelect());
            if ((c.equals("java.lang.String.format") || c.endsWith(".formatted")) && !mi.getArguments().isEmpty()) formatted = true;
        }
        if (e instanceof MemberSelectTree ms) {
            name = recvType(u, s, ms.getExpression()) + "." + ms.getIdentifier();
        }
        if (e instanceof IdentifierTree id) name = id.getName().toString();
        return new Val(false, null, name, formatted, tainted);
    }

    static final Set<String> ENTRY_ANNOTATIONS = Set.of("GetMapping", "PostMapping", "PutMapping", "DeleteMapping",
            "PatchMapping", "RequestMapping", "GET", "POST", "PUT", "DELETE", "Path", "KafkaListener", "RabbitListener",
            "Scheduled", "EventListener", "WebServlet", "MessageMapping", "JmsListener", "SqsListener");
    static final Set<String> SERVLET = Set.of("doGet", "doPost", "doPut", "doDelete", "service");

    static String entryKind(MethodTree m, ClassTree cls) {
        for (AnnotationTree a : m.getModifiers().getAnnotations()) {
            String n = a.getAnnotationType().toString();
            n = n.substring(n.lastIndexOf('.') + 1);
            if (ENTRY_ANNOTATIONS.contains(n)) return "annotated: @" + n;
        }
        if (m.getName().contentEquals("main") && m.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.STATIC))
            return "main";
        if (SERVLET.contains(m.getName().toString()) && cls != null && cls.getExtendsClause() != null
                && cls.getExtendsClause().toString().endsWith("Servlet")) return "servlet: " + m.getName();
        return null;
    }

    static void scope(Unit u, MethodTree m) { scope(u, m, null); }

    static void scope(Unit u, MethodTree m, ClassTree cls) {
        Scope s0 = null;
        String cname = cls == null ? "?" : cls.getSimpleName().toString();
        u.curFunc = cname + "." + m.getName();
        long dpos = u.sp.getStartPosition(u.cu, m);
        int dline = (int) u.cu.getLineMap().getLineNumber(dpos);
        boolean pub = m.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.PUBLIC)
                && cls != null && cls.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.PUBLIC);
        String ek = entryKind(m, cls);
        StringBuilder ann = new StringBuilder("[");
        String route = null;
        List<AnnotationTree> all = new ArrayList<>(m.getModifiers().getAnnotations());
        if (cls != null) all.addAll(cls.getModifiers().getAnnotations());
        for (AnnotationTree a : all) {
            String n = a.getAnnotationType().toString(); n = n.substring(n.lastIndexOf('.') + 1);
            if (ann.length() > 1) ann.append(",");
            ann.append(esc(n));
            if (route == null && n.endsWith("Mapping") && !a.getArguments().isEmpty() && m.getModifiers().getAnnotations().contains(a)) {
                ExpressionTree arg = a.getArguments().get(0);
                if (arg instanceof AssignmentTree at) arg = at.getExpression();
                if (arg instanceof LiteralTree lt && lt.getValue() instanceof String sv) route = sv;
            }
        }
        ann.append("]");
        StringBuilder ps = new StringBuilder("[");
        for (VariableTree p : m.getParameters()) {
            if (ps.length() > 1) ps.append(",");
            StringBuilder pa = new StringBuilder("[");
            for (AnnotationTree a : p.getModifiers().getAnnotations()) {
                String n = a.getAnnotationType().toString(); n = n.substring(n.lastIndexOf('.') + 1);
                if (pa.length() > 1) pa.append(","); pa.append(esc(n));
            }
            ps.append("{\"name\":").append(esc(p.getName().toString())).append(",\"type\":").append(esc(String.valueOf(p.getType())))
              .append(",\"annotations\":").append(pa.append("]")).append("}");
        }
        ps.append("]");
        u.out.append("{\"def\":").append(esc(u.curFunc)).append(",\"file\":").append(esc(u.file))
             .append(",\"line\":").append(dline).append(pub ? ",\"exported\":true" : "")
             .append(ek != null ? ",\"entry\":" + esc(ek) : "")
             .append(",\"annotations\":").append(ann).append(route != null ? ",\"route\":" + esc(route) : "")
             .append(",\"params\":").append(ps).append("}\n");
        Scope s = new Scope();
        s.types.putAll(u.fieldTypes);  // fields: private final Importer importer = ...
        s.types.put("this", cls == null ? "?" : cls.getSimpleName().toString());
        for (VariableTree p : m.getParameters()) {
            String n = p.getName().toString();
            s.tainted.add(n);
            String t = u.typeOf(p.getType());
            if (t != null) s.types.put(n, t);
        }
        if (m.getBody() == null) return;
        List<Map.Entry<String, ExpressionTree>> binds = new ArrayList<>();
        new TreeScanner<Void, Void>() {
            @Override public Void visitVariable(VariableTree v, Void x) {
                String n = v.getName().toString();
                String t = v.getType() == null ? null : u.typeOf(v.getType());
                if (t != null && !t.equals("var")) s.types.put(n, t);
                if (v.getInitializer() != null) {
                    binds.add(Map.entry(n, v.getInitializer()));
                    s.boundOf.put(v.getInitializer(), n);
                }
                return super.visitVariable(v, x);
            }
            @Override public Void visitAssignment(AssignmentTree a, Void x) {
                if (a.getVariable() instanceof IdentifierTree id) {
                    binds.add(Map.entry(id.getName().toString(), a.getExpression()));
                    s.boundOf.put(a.getExpression(), id.getName().toString());
                }
                return super.visitAssignment(a, x);
            }
            @Override public Void visitEnhancedForLoop(EnhancedForLoopTree f, Void x) {
                binds.add(Map.entry(f.getVariable().getName().toString(), f.getExpression()));
                return super.visitEnhancedForLoop(f, x);
            }
        }.scan(m.getBody(), null);
        for (var b : binds) { // `var x = f()` / untyped: type by producer
            if (!s.types.containsKey(b.getKey()) || s.types.get(b.getKey()).equals("var")) {
                if (b.getValue() instanceof MethodInvocationTree mi) s.types.put(b.getKey(), callee(u, s, mi.getMethodSelect()) + "()");
                else if (b.getValue() instanceof NewClassTree nc) s.types.put(b.getKey(), u.typeOf(nc.getIdentifier()));
            }
        }
        Map<String, Integer> count = new HashMap<>();
        for (var b : binds) count.merge(b.getKey(), 1, Integer::sum);
        s.consts.putAll(u.fieldConsts);
        for (var b : binds) {
            if (b.getValue() instanceof LiteralTree lt && count.get(b.getKey()) == 1) s.consts.put(b.getKey(), lt.getValue());
            else s.consts.remove(b.getKey());
        }
        for (boolean changed = true; changed; ) {
            changed = false;
            for (var b : binds) {
                if (s.tainted.contains(b.getKey())) continue;
                boolean hit = hasSource(u, s, b.getValue());
                for (String n : names(b.getValue())) if (s.tainted.contains(n)) hit = true;
                if (hit) { s.tainted.add(b.getKey()); changed = true; }
            }
        }
        new TreeScanner<Void, Void>() {
            @Override public Void visitMethodInvocation(MethodInvocationTree mi, Void x) {
                if (mi.getMethodSelect() instanceof MemberSelectTree ms && ms.getExpression() instanceof IdentifierTree id)
                    s.later.computeIfAbsent(id.getName().toString(), k -> new ArrayList<>()).add("." + ms.getIdentifier());
                return super.visitMethodInvocation(mi, x);
            }
        }.scan(m.getBody(), null);
        new TreeScanner<Void, Void>() {
            void emit(Tree node, String callee, String method, List<? extends ExpressionTree> args) {
                long pos = u.sp.getStartPosition(u.cu, node);
                int line = (int) u.cu.getLineMap().getLineNumber(pos);
                String[] lines = u.src.split("\n", -1);
                String snip = line - 1 < lines.length ? lines[line - 1].strip() : "";
                if (snip.length() > 160) snip = snip.substring(0, 160);
                List<String> a = new ArrayList<>();
                for (ExpressionTree e : args) a.add(value(u, s, e).json());
                StringBuilder j = new StringBuilder("{\"file\":").append(esc(u.file)).append(",\"line\":").append(line)
                        .append(",\"callee\":").append(esc(callee));
                if (method != null) j.append(",\"method\":").append(esc(method));
                j.append(",\"args\":[").append(String.join(",", a)).append("]");
                String bound = s.boundOf.get(node);
                if (bound != null) {
                    j.append(",\"bound_to\":").append(esc(bound));
                    List<String> l = s.later.getOrDefault(bound, List.of());
                    j.append(",\"later_calls\":[");
                    for (int i = 0; i < l.size(); i++) j.append(i > 0 ? "," : "").append(esc(l.get(i)));
                    j.append("]");
                }
                j.append(",\"func\":").append(esc(u.curFunc));
                j.append(",\"snippet\":").append(esc(snip)).append("}\n");
                u.out.append(j);
            }
            @Override public Void visitMethodInvocation(MethodInvocationTree mi, Void x) {
                String m = mi.getMethodSelect() instanceof MemberSelectTree ms ? ms.getIdentifier().toString() : null;
                emit(mi, callee(u, s, mi.getMethodSelect()), m, mi.getArguments());
                return super.visitMethodInvocation(mi, x);
            }
            @Override public Void visitNewClass(NewClassTree nc, Void x) {
                emit(nc, u.typeOf(nc.getIdentifier()) + ".<init>", null, nc.getArguments());
                return super.visitNewClass(nc, x);
            }
        }.scan(m.getBody(), null);
    }

    public static void main(String[] argv) throws Exception {
        JavaCompiler jc = ToolProvider.getSystemJavaCompiler();
        int rc = 0;
        for (String path : argv) {
            String src = Files.readString(Path.of(path));
            JavaFileObject fo = new SimpleJavaFileObject(URI.create("string:///" + path.replace('\\', '/')), JavaFileObject.Kind.SOURCE) {
                @Override public CharSequence getCharContent(boolean b) { return src; }
            };
            DiagnosticCollector<JavaFileObject> diag = new DiagnosticCollector<>();
            JavacTask task = (JavacTask) jc.getTask(null, null, diag, List.of("-proc:none"), null, List.of(fo));
            for (CompilationUnitTree cu : task.parse()) {
                Unit u = new Unit(cu, path, src);
                u.sp = Trees.instance(task).getSourcePositions();
                new TreeScanner<Void, Void>() { // static final String ALG = "MD5";
                    @Override public Void visitVariable(VariableTree v, Void x) {
                        String ft = v.getType() == null ? null : u.typeOf(v.getType());
                        if (ft != null && !ft.equals("var")) u.fieldTypes.put(v.getName().toString(), ft);
                        if (v.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.FINAL)
                                && v.getInitializer() instanceof LiteralTree lt)
                            u.fieldConsts.put(v.getName().toString(), lt.getValue());
                        return null;
                    }
                    @Override public Void visitMethod(MethodTree m, Void x) { return null; }
                }.scan(cu, null);
                new TreeScanner<Void, Void>() {
                    ClassTree cls;
                    @Override public Void visitClass(ClassTree c, Void x) {
                        ClassTree prev = cls; cls = c; super.visitClass(c, x); cls = prev; return null;
                    }
                    @Override public Void visitMethod(MethodTree m, Void x) { scope(u, m, cls); return null; }
                }.scan(cu, null);
                System.out.print(u.out);
            }
            for (var d : diag.getDiagnostics())
                if (d.getKind() == Diagnostic.Kind.ERROR) { System.err.println(path + ": " + d.getMessage(null)); rc = 1; }
        }
        System.exit(rc);
    }
}
