import json,unittest
from route_probe import probe,route
from flasher import FlasherError
from unittest.mock import patch
class Routes(unittest.TestCase):
    def win(self,**update):
        def run(args):
            self.assertIn("Find-NetRoute",args[-1])
            x=dict(index=19,source="192.168.1.254",ip_index=19,prefix="192.168.1.0/24",next_hop="0.0.0.0",defaults=0,adapter_count=1,status="Up",hardware=True,source_count=1,address_state="Preferred")
            for target,src,pref in (("192.168.0.1","192.168.0.254","192.168.0.0/24"),("10.0.0.1","10.0.0.254","10.0.0.1/32")):
                if "'"+target+"'" in args[-1]:x.update(source=src,prefix=pref)
            x.update(update);return json.dumps(x)
        return run
    def test_windows_default_on_other_interface_is_fine(self):
        r=probe("192.168.1.1","Windows",self.win())
        self.assertEqual(r["interface"],"windows:19");self.assertEqual(r["sources"]["10.0.0.1"],"10.0.0.254")
        for bad in (dict(defaults=1),dict(next_hop="10.0.0.5"),dict(hardware=False),dict(source_count=2),dict(prefix="0.0.0.0/0"),dict(address_state="Duplicate")):
            with self.assertRaises(FlasherError):probe("192.168.1.1","Windows",self.win(**bad))
    def test_installed_fip_normal_lan_only(self):
        self.assertEqual(route("192.168.1.1","Windows",self.win(defaults=1),allow_default=True),
                         ("windows:19","192.168.1.254"))
        for bad in (dict(next_hop="192.168.1.9"),dict(prefix="0.0.0.0/0"),dict(hardware=False),dict(source_count=2)):
            with self.assertRaises(FlasherError):
                route("192.168.1.1","Windows",self.win(defaults=1,**bad),allow_default=True)
        with self.assertRaises(FlasherError):
            route("192.168.1.1","Windows",self.win(defaults=1))
    def test_windows_not_same_adapter(self):
        def run(args):
            return self.win(index=11,ip_index=11)(args) if "'10.0.0.1'" in args[-1] else self.win()(args)
        with self.assertRaises(FlasherError):probe("192.168.1.1","Windows",run)
    def test_macos(self):
        def run(args):
            if "route" in args[0]:return "interface: en7\nflags: <UP,DONE,STATIC>\n"
            if "netstat" in args[0]:return "default 10.0.0.5 UGSc en0\n"
            return "inet 192.168.1.254 netmask 0xffffff00\ninet 192.168.0.254 netmask 0xffffff00\ninet 10.0.0.254 netmask 0xffffff00\nstatus: active\n"
        r=probe("192.168.1.1","Darwin",run);self.assertEqual(r["interface"],"macos:en7")
        def bad(args):return "default 192.168.1.1 UGSc en7\n" if "netstat" in args[0] else run(args)
        with self.assertRaises(FlasherError):probe("192.168.1.1","Darwin",bad)
    def test_linux(self):
        def run(args):
            if "get" in args:return '[{"dev":"labtest","prefsrc":"192.168.1.254"}]'
            if "route" in args:return '[{"dst":"192.168.1.0/24","dev":"labtest"}]'
            return '[{"ifname":"labtest","addr_info":[{"local":"192.168.1.254"}]}]'
        self.assertEqual(route("192.168.1.1","Linux",run),("linux:labtest","192.168.1.254"))
    def test_invalid_address(self):
        with self.assertRaises(FlasherError):probe("192.168.1.1;touch bad","Windows",lambda x:self.fail("command called"))
