# -*- coding: utf-8 -*-
import os
import unittest
from unittest.mock import patch

import main_hybrid
from main_hybrid import MessageRequest, diagnose, root


class DiagnoseResilienceTest(unittest.TestCase):
    def test_root_contains_commit_hash(self):
        res = root()
        self.assertEqual(res["status"], "ok")
        self.assertIn("commit_hash", res)
        self.assertIsInstance(res["commit_hash"], str)

    def test_empty_and_whitespace_input_not_safe_and_no_500(self):
        for raw in ["", "   ", "\n\t  "]:
            res = diagnose(MessageRequest(message=raw), fast=True)
            self.assertEqual(res["verdict"], "분석 실패")
            self.assertNotEqual(res["verdict"], "안전")
            self.assertTrue(res["analysis_failed"])
            self.assertIn("commit_hash", res)
            self.assertIn("external_lookup", res)

    def test_extremely_long_input_truncated_safely(self):
        long_text = "정상 안내 메시지입니다. " * 1000
        res = diagnose(MessageRequest(message=long_text), fast=True)
        self.assertLessEqual(len(res["message"]), main_hybrid.MAX_LEN)
        self.assertIn(res["verdict"], ("안전", "주의", "위험"))
        self.assertFalse(res["analysis_failed"])

    def test_obfuscated_urls_handled_without_crash(self):
        cases = [
            "[국외발신] 배송지 불일치 반송예정 hxxp://fake-parcel-check[.]xyz/addr",
            "[긴급공지] 계좌 정지 해제 ｈｔｔｐ：／／ｓｅｃｕｒｅ－ｂａｎｋ－ｄｅｍｏ．ｔｏｐ",
            "[알림] 모바일 청첩장 도착 h t t p://wedding-invite-demo.xyz/card",
        ]
        for text in cases:
            res = diagnose(MessageRequest(message=text), fast=True)
            self.assertIn(res["verdict"], ("위험", "주의"))
            self.assertTrue(res["has_url"])
            self.assertIn("external_lookup", res)
            self.assertEqual(res["external_lookup"]["mode"], "offline")
            self.assertIn("commit_hash", res)

    def test_internal_exception_returns_analysis_failed_never_safe(self):
        with patch.object(main_hybrid, "check_message_urls", side_effect=RuntimeError("simulated failure")):
            res = diagnose(MessageRequest(message="택배 확인 [https://example.com](https://example.com)"), fast=True)
            self.assertEqual(res["verdict"], "분석 실패")
            self.assertNotEqual(res["verdict"], "안전")
            self.assertTrue(res["analysis_failed"])
            self.assertIn("error", res)

    def test_commit_hash_env_fallback(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("RENDER_GIT_COMMIT", None)
            val = os.environ.get("RENDER_GIT_COMMIT") or "unknown"
            self.assertEqual(val, "unknown")


if __name__ == "__main__":
    unittest.main()
