import pathlib, subprocess, sys
t = pathlib.Path("servicenow/live.py"); orig = t.read_text(encoding="utf-8")
M = {
 "guard allows any method on tables": ('        raise GuardViolation(f"{method} {path} is not one of', '        if table: return\n        raise GuardViolation(f"{method} {path} is not one of'),
 "dry run writes anyway": ("    apply = bool(getattr(args, \"apply\", False))", "    apply = True"),
 "marker check dropped (ticket rows)": ("ours = (str(row.get(\"short_description\", \"\")).startswith(MARKER) and ", "ours = (True and "),
 "marker check dropped (adapter tickets)": ("ours = (ticket.untrusted_text.short_description.startswith(MARKER) and ", "ours = (True and "),
 "approve patches with admin credentials": ('self.write("PATCH", "sysapproval_approver", mine[0]["sys_id"], approver_creds,', 'self.write("PATCH", "sysapproval_approver", mine[0]["sys_id"], admin,'),
 "record guard off": ("        elif sys_id not in self.vetted:", "        elif False:"),
 "cleanup trusts the server filter": ("            try:\n                self.vet_row(row)\n            except Refused:\n                continue\n", "            self.vetted.add(row['sys_id'])\n"),
 "propose allowed after approval": ("        if decided:\n            raise Refused", "        if False:\n            raise Refused"),
 "password printed in errors": ('raise LiveError(f"{what}: access denied ({response.status_code}) for that account")', 'raise LiveError(f"{what}: access denied for {auth}")'),
}
missed = []
for name, (a, b) in M.items():
    if a not in orig: print("N/A", name); missed.append(name); continue
    t.write_text(orig.replace(a, b, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "tests/unit/test_live.py", "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True)
    finally:
        t.write_text(orig, encoding="utf-8")
    print(("CAUGHT " if r.returncode else "MISSED ") + name)
    if not r.returncode: missed.append(name)
print("missed:", missed)
