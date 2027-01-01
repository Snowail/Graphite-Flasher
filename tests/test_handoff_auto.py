import unittest
from unittest.mock import patch
from handoff import LiveHandoff
from handoff_auto import nominate, verify_reply
from flasher import FlasherError
class Auto(unittest.TestCase):
    def setUp(self):
        self.proof=LiveHandoff("a"*32,"b"*32,(("bosa","1"*64,"2"*64),("ri","3"*64,"4"*64)))
        self.device={"session_id":self.proof.recovery_session,"layout_id":"c"*64,"board":"nokia,xg-040g-md-ubi"}
    def test_random_transcript(self):
        first=nominate(self.proof,self.device,isolated_direct_link=True)
        second=nominate(self.proof,self.device,isolated_direct_link=True)
        self.assertEqual(len(first.body["handoff"]),357)
        self.assertNotEqual(first.expected,second.expected)
        self.assertTrue(verify_reply(first,(first.expected+"\n").encode()))
        self.assertFalse(verify_reply(second,(first.expected+"\n").encode()))
        self.assertFalse(verify_reply(first,b""))
    def test_wrong_target(self):
        with self.assertRaises(FlasherError):nominate(self.proof,self.device,isolated_direct_link=False)
        with self.assertRaises(FlasherError):nominate(None,self.device,isolated_direct_link=True)
        self.device["session_id"]="0"*32
        with self.assertRaises(FlasherError):nominate(self.proof,self.device,isolated_direct_link=True)
    def test_transcript_bound(self):
        with patch("handoff_auto.secrets.token_bytes",return_value=b"x"*32):
            a=nominate(self.proof,self.device,isolated_direct_link=True)
            self.device["layout_id"]="f"*64
            b=nominate(self.proof,self.device,isolated_direct_link=True)
        self.assertNotEqual(a.expected,b.expected)
if __name__=="__main__":unittest.main()
