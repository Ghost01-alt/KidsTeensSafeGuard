import os, sys, tempfile, json, winreg
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import KidsTeensSafeGuard as sg
P = sg.PROXY_REG_SUBKEY
def rd():
    return sg._read_proxy_key(winreg.HKEY_CURRENT_USER, P), sg._parse_connection_blob(sg._read_connection_blob(winreg.HKEY_CURRENT_USER, P) or b"")
with tempfile.TemporaryDirectory() as d:
    backup = os.path.join(d, "user_proxy_backup.json")
    sg._set_proxy_all(winreg.HKEY_CURRENT_USER, P, 1, "127.0.0.1:8080", "localhost", our=True)
    print("before", rd())
    ok, detail = sg.uninstall_restore_all_proxies(backup, "127.0.0.1:8080", d)
    cur, blob = rd()
    print("after", ok, detail, cur, blob)
    assert ok and cur["enable"] == 0 and not (blob and blob["flags"] & 2)
    app = sg.SafeGuardApp(data_dir=d, dry_run=False, enable_family_dns=False, proxy_port=8080)
    sg._set_proxy_all(winreg.HKEY_CURRENT_USER, P, 1, "127.0.0.1:8080", "localhost", our=True)
    app.perform_uninstall(notify_server=False)
    cur, blob = rd()
    print("after perform_uninstall", cur, blob, app.uninstall_proxy_ok, app.uninstall_proxy_detail)
    assert cur["enable"] == 0 and app.uninstall_proxy_ok
print("wine uninstall proxy test PASS")
