# AI code checker
import ast, re, sys


class Checker:
    # constructor
    def __init__(self):
        self.res = []
        self.lines = None
        self.tree = None
        self.name = None
    # run everything
    def run(self, p):
        try:
            f = open(p, encoding="utf-8")
            txt = f.read()
            self.lines = txt.splitlines()
            self.tree = ast.parse(txt)
            self.name = p
        except:
            return -1
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Call):
                fn = self.nm(n.func)
                if fn == "eval" or fn == "exec":
                    self.add("SECURITY", 1, n.lineno, fn + "() runs any code it receives: parse the input explicitly instead")
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if self.nm(t) != "" and re.search(r"(password|passwd|pwd|secret|api_?key|token)", self.nm(t), re.IGNORECASE) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) and n.value.value != "":
                        self.add("SECURITY", 1, n.lineno, "secret written inside the code: load it from an environment variable")
            if isinstance(n, ast.keyword):
                if n.arg and re.search(r"(password|passwd|pwd|secret|api_?key|token)", n.arg, re.IGNORECASE) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) and n.value.value != "":
                    self.add("SECURITY", 1, n.lineno, "secret written inside the code: load it from an environment variable")
            if isinstance(n, ast.BinOp) or isinstance(n, ast.JoinedStr):
                a = False
                b = False
                for x in ast.walk(n):
                    if isinstance(x, ast.Constant) and isinstance(x.value, str) and x.value.strip().upper().startswith(("SELECT", "INSERT", "UPDATE", "DELETE", "DROP")):
                        a = True
                    if isinstance(x, (ast.Name, ast.Attribute, ast.Call, ast.FormattedValue)):
                        b = True
                if a and b:
                    self.add("SECURITY", 1, n.lineno, "SQL query built from strings (SQL injection): use a parameterized query with ? placeholders")
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format" and isinstance(n.func.value, ast.Constant) and isinstance(n.func.value.value, str) and n.func.value.value.strip().upper().startswith(("SELECT", "INSERT", "UPDATE", "DELETE", "DROP")):
                self.add("SECURITY", 1, n.lineno, "SQL query built from strings (SQL injection): use a parameterized query with ? placeholders")
            if isinstance(n, ast.Call):
                s = False
                for k in n.keywords:
                    if k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True:
                        s = True
                if self.nm(n.func) == "os.system" or s:
                    self.add("SECURITY", 1, n.lineno, "command runs through the shell (command injection): pass a list of arguments without shell=True")
                if self.nm(n.func) in ["pickle.load", "pickle.loads", "marshal.loads"]:
                    self.add("SECURITY", 2, n.lineno, self.nm(n.func) + "() can run hidden code from the data: use json for untrusted data")
                if self.nm(n.func) in ["hashlib.md5", "hashlib.sha1"]:
                    self.add("SECURITY", 2, n.lineno, self.nm(n.func) + " is too weak for passwords: use hashlib.pbkdf2_hmac with a salt")
        # duplicates
        c = []
        for i in range(len(self.lines)):
            if self.lines[i].strip() != "" and not self.lines[i].strip().startswith("#"):
                c.append((i + 1, self.lines[i].strip()))
        d = {}
        i = 0
        while i <= len(c) - 5:
            k = tuple(x[1] for x in c[i:i + 5])
            o = d.setdefault(k, i)
            if o + 5 <= i:
                L = 5
                while i + L < len(c) and o + L < i and c[o + L][1] == c[i + L][1]:
                    L += 1
                self.add("DUPLICATE", 3, c[i][0], "lines " + str(c[i][0]) + "-" + str(c[i + L - 1][0]) + " repeat lines " + str(c[o][0]) + "-" + str(c[o + L - 1][0]) + ": move them into one shared function")
                i += L
            else:
                i += 1
        return 0

    def add(self, cat, sev, line, msg):
        if [cat, sev, line, msg] not in self.res:
            self.res.append([cat, sev, line, msg])

    def nm(self, n):
        if isinstance(n, ast.Name): return n.id
        if isinstance(n, ast.Attribute):
            o = self.nm(n.value)
            if o: return o + "." + n.attr
            return n.attr
        return ""
    # print the report
    def show(self):
        print("AI Code Review: " + self.name)
        print("=" * 60)
        self.res.sort(key=lambda r: (r[1], r[2]))
        for r in self.res:
            print("[" + ["HIGH", "MEDIUM", "LOW"][r[1] - 1].ljust(6) + "] " + r[0].ljust(9) + " line " + str(r[2]).rjust(3) + ": " + r[3])
        print("-" * 60)
        if len(self.res) == 0:
            print("No issues found ✅")
        else:
            print("Summary: " + str(len([r for r in self.res if r[1] == 1])) + " high, " + str(len([r for r in self.res if r[1] == 2])) + " medium, " + str(len([r for r in self.res if r[1] == 3])) + " low (" + str(len(self.res)) + " total)")


x = Checker()
if x.run(sys.argv[1]) == -1:
    print("error")
else:
    x.show()
