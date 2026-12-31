import os, tempfile, types, json
import KidsTeensSafeGuard as sg

class Key:
    def __init__(self, path): self.path=path
    def __enter__(self): return self
    def __exit__(self,*a): return False
    def close(self): pass

class Reg:
    HKEY_CURRENT_USER="HKCU"
    HKEY_LOCAL_MACHINE="HKLM"
    HKEY_USERS="HKU"
    KEY_READ=1; KEY_SET_VALUE=2; KEY_ALL_ACCESS=3
    REG_DWORD=4; REG_SZ=1; REG_BINARY=3
    def __init__(self): self.data={}
    def path(self, root, sub):
        base=root.path if isinstance(root,Key) else root
        return base + ("\\"+sub if sub else "")
    def CreateKey(self,root,sub):
        p=self.path(root,sub)
        parts=p.split("\\")
        for i in range(1,len(parts)+1):
            self.data.setdefault("\\".join(parts[:i]),{})
        return Key(p)
    def OpenKey(self,root,sub,res=0,access=0):
        p=self.path(root,sub)
        if p not in self.data: raise FileNotFoundError(p)
        return Key(p)
    def CloseKey(self,k): pass
    def SetValueEx(self,k,n,r,t,v): self.data[k.path][n]=(v,t)
    def QueryValueEx(self,k,n):
        d=self.data[k.path]
        if n not in d: raise FileNotFoundError(n)
        return d[n]
    def DeleteValue(self,k,n):
        if n not in self.data[k.path]: raise FileNotFoundError(n)
        del self.data[k.path][n]
    def EnumKey(self,k,i):
        pre=k.path+"\\"
        children=sorted({p[len(pre):].split("\\")[0] for p in self.data if p.startswith(pre)})
        if i>=len(children): raise OSError("end")
        return children[i]
    def DeleteKey(self,root,sub):
        self.data.pop(self.path(root,sub),None)

r=Reg()
sg.winreg=r
sg.os=types.SimpleNamespace(**{k:getattr(os,k) for k in dir(os) if not k.startswith("__")})
sg.os.name="nt"
sg.is_admin=lambda:True
sg.flush_dns=lambda:None
sg.log=lambda *a:None
notes=[]
sg._publish_proxy_change=lambda d=None:notes.append(d)
sg.HOSTS_PATH="/nonexistent-safeguard-hosts"

S1="S-1-5-21-1"; S2="S-1-5-21-2"
P=sg.PROXY_REG_SUBKEY
for sid in (S1,):
 r.CreateKey("HKU",sid+"\\"+P)
r.CreateKey("HKCU",P)
orig=sg._make_connection_blob(None,0,"","") 
sg._write_connection_blob("HKU",S1+"\\"+P,orig)

# Legacy browser policy
k=r.CreateKey("HKLM",r"Software\Policies\Microsoft\Edge")
r.SetValueEx(k,"ProxyMode",0,r.REG_SZ,"fixed_servers")
r.SetValueEx(k,"ProxyServer",0,r.REG_SZ,"127.0.0.1:8080")

with tempfile.TemporaryDirectory() as d:
 app=sg.SafeGuardApp(data_dir=d,dry_run=True,enable_family_dns=False,proxy_port=0)
 app.proxy_port=8080
 app.actual_proxy_port=8080
 health=[True]
 app.ensure_proxy=lambda quiet=True: health[0]
 app.dry_run=False
 app._maintain_proxy()
 a=S1+"\\"+P
 assert sg._registry_proxy_is("HKU",a,"127.0.0.1:8080","localhost;127.0.0.1;<local>;kidsteens-safeguard.kidsteenssafeguard.workers.dev")
 assert r.data.get("HKLM\\"+r"Software\Policies\Microsoft\Edge")=={}
 count=len(notes)
 app._maintain_proxy()
 assert len(notes)==count, "unchanged settings should not rewrite"

 # New user logs on while protection is off.
 r.CreateKey("HKU",S2+"\\"+P)
 app._maintain_proxy()
 assert sg._read_proxy_key("HKU",S2+"\\"+P)["enable"]==1

 app.start_protection(quiet=True)
 app.stop_protection(quiet=True)
 assert sg._read_proxy_key("HKU",a)["enable"]==1

 health[0]=False
 app._maintain_proxy()
 for sid in (S1,S2):
   cur=sg._read_proxy_key("HKU",sid+"\\"+P)
   assert cur["enable"]==0,(sid,cur)
   blob=sg._parse_connection_blob(sg._read_connection_blob("HKU",sid+"\\"+P))
   assert not blob["flags"]&2
 assert sg._read_connection_blob("HKU",a)==orig

 health[0]=True
 app._maintain_proxy()
 assert sg._read_proxy_key("HKU",a)["enable"]==1
 app.restore_network_state(quiet=True)
 assert sg._read_proxy_key("HKU",a)["enable"]==0
 assert sg._read_connection_blob("HKU",a)==orig
 assert not os.path.exists(app.user_proxy_backup_file)
 app.dry_run=True
 app.shutdown()
print("registry apply, logon, fail-open, restore: PASS")

# ---- 4.0.1 uninstall proxy restore ----
def fresh():
    r.data.clear()
    r.CreateKey("HKU", S1 + "\\" + P)
    r.CreateKey("HKCU", P)

def set_ours(root, sub):
    sg._set_proxy_all(root, sub, 1, "127.0.0.1:8080", "localhost", our=True)

with tempfile.TemporaryDirectory() as d:
    backup = os.path.join(d, "user_proxy_backup.json")
    # Case 1: no backup, signed-in user's proxy left ON pointing at our proxy (the laptop bug)
    fresh()
    set_ours("HKU", S1 + "\\" + P)
    set_ours("HKCU", P)
    ok, detail = sg.uninstall_restore_all_proxies(backup, "127.0.0.1:8080", d)
    cur = sg._read_proxy_key("HKU", S1 + "\\" + P)
    assert ok, detail
    assert cur["enable"] == 0, cur
    assert r.data["HKU\\" + S1 + "\\" + P].get("ProxyServer", ("",))[0] == ""
    blob = sg._parse_connection_blob(sg._read_connection_blob("HKU", S1 + "\\" + P))
    assert not (blob["flags"] & 2), blob
    assert sg._read_proxy_key("HKCU", P)["enable"] == 0
    print("case 1 no backup, leftover our proxy -> off:", detail, "PASS")

    # Case 2: backup present with the user's original proxy (company proxy)
    fresh()
    sg._set_proxy_all("HKU", S1 + "\\" + P, 1, "proxy.corp:3128", "")
    orig_blob = sg._read_connection_blob("HKU", S1 + "\\" + P)
    sg._persistent_apply_user_proxies("127.0.0.1:8080", "localhost", backup)
    assert sg._read_proxy_key("HKU", S1 + "\\" + P)["server"] == "127.0.0.1:8080"
    assert os.path.exists(backup)
    ok, detail = sg.uninstall_restore_all_proxies(backup, "127.0.0.1:8080", d)
    cur = sg._read_proxy_key("HKU", S1 + "\\" + P)
    assert ok and cur["enable"] == 1 and cur["server"] == "proxy.corp:3128", (detail, cur)
    assert sg._read_connection_blob("HKU", S1 + "\\" + P) == orig_blob
    print("case 2 backup with user's own proxy -> restored:", cur, "PASS")

    # Case 3: backup itself points at our proxy -> off and ProxyServer removed
    fresh()
    set_ours("HKU", S1 + "\\" + P)
    bad = sg._snapshot_proxy("HKU", S1 + "\\" + P, "127.0.0.1:9999")  # snapshot that did not recognise ours
    bad.update({"enable": 1, "server": "127.0.0.1:8080"})
    bad["connection_blob"] = __import__("base64").b64encode(sg._read_connection_blob("HKU", S1 + "\\" + P)).decode()
    json.dump({S1: bad}, open(backup, "w"))
    ok, detail = sg.uninstall_restore_all_proxies(backup, "127.0.0.1:8080", d)
    cur = sg._read_proxy_key("HKU", S1 + "\\" + P)
    assert ok and cur["enable"] == 0, (detail, cur)
    assert r.data["HKU\\" + S1 + "\\" + P].get("ProxyServer", ("",))[0] == ""
    blob = sg._parse_connection_blob(sg._read_connection_blob("HKU", S1 + "\\" + P))
    assert not (blob["flags"] & 2) and "8080" not in blob["server"], blob
    print("case 3 backup points at our proxy -> off:", cur, "PASS")

    # Case 4: unrelated user proxy, no backup -> untouched
    fresh()
    sg._set_proxy_all("HKU", S1 + "\\" + P, 1, "proxy.corp:3128", "")
    ok, detail = sg.uninstall_restore_all_proxies(backup, "127.0.0.1:8080", d)
    cur = sg._read_proxy_key("HKU", S1 + "\\" + P)
    assert ok and cur["enable"] == 1 and cur["server"] == "proxy.corp:3128", cur
    print("case 4 unrelated proxy untouched PASS")

    # Case 5: full perform_uninstall restores before deleting data dir
    fresh()
    set_ours("HKU", S1 + "\\" + P)
    app = sg.SafeGuardApp(data_dir=d, dry_run=True, enable_family_dns=False, proxy_port=0)
    app.proxy_port = 8080; app.actual_proxy_port = 8080
    app.dry_run = False
    sg.remove_startup_task = lambda: None
    sg.remove_uninstall_registry = lambda: None
    sg.remove_start_menu_shortcut = lambda: None
    sg.launch_detached = lambda a: None
    app.perform_uninstall(notify_server=False)
    cur = sg._read_proxy_key("HKU", S1 + "\\" + P)
    assert cur["enable"] == 0 and app.uninstall_proxy_ok, (cur, getattr(app, "uninstall_proxy_detail", None))
    assert not os.path.exists(d)
    print("case 5 perform_uninstall clears proxy before deleting data PASS")
print("uninstall proxy tests PASS")
fresh()
set_ours("HKU", S1 + "\\" + P)
sg._persistent_restore_user_proxies = lambda b, a: False
sg._force_direct_if_ours("HKU", S1 + "\\" + P, "127.0.0.1:8080")
d = r.data["HKU\\" + S1 + "\\" + P]
assert d["ProxyEnable"][0] == 0 and "ProxyServer" not in d, d
print("force clear deletes ProxyServer=127.0.0.1:8080 PASS", d)
