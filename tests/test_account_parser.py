from __future__ import annotations

import unittest

from app.account_parser import ParseError, parse_line, parse_text


class ParseLineTest(unittest.TestCase):
    def test_basic_four_dash(self) -> None:
        acc = parse_line("User@Example.com----P@ssw0rd!----JBSWY3DPEHPK3PXP", 1)
        self.assertEqual(acc.email, "user@example.com")
        self.assertEqual(acc.password, "P@ssw0rd!")
        self.assertEqual(acc.secret, "JBSWY3DPEHPK3PXP")

    def test_pipe_separator(self) -> None:
        acc = parse_line("a@b.com|pwd123|KRSXG5CTMVRXEZLU", 2)
        self.assertEqual(acc.email, "a@b.com")
        self.assertEqual(acc.password, "pwd123")
        self.assertEqual(acc.secret, "KRSXG5CTMVRXEZLU")

    def test_otpauth_secret(self) -> None:
        line = "a@b.com----pwd----otpauth://totp/x?secret=KRSXG5CTMVRXEZLU&issuer=x"
        acc = parse_line(line, 3)
        self.assertEqual(acc.secret, "KRSXG5CTMVRXEZLU")

    def test_extra_columns_with_note(self) -> None:
        acc = parse_line("a@b.com----pwd----JBSWY3DPEHPK3PXP----plus", 4)
        self.assertEqual(acc.note, "plus")
        self.assertEqual(acc.secret, "JBSWY3DPEHPK3PXP")

    def test_spaced_secret(self) -> None:
        acc = parse_line("a@b.com----pwd----JBSW Y3DP EHPK 3PXP", 5)
        self.assertEqual(acc.secret, "JBSWY3DPEHPK3PXP")

    def test_multi_at_email(self) -> None:
        """真实世界存在 local@domain@host.tld 的地址，不能被判死。"""
        email = "arlolhemnaenbtrougmafnijealrd0z6840@09gm63ai@gl.macoilm.com"
        acc = parse_line(f"{email}----pwd----JBSWY3DPEHPK3PXP", 1)
        self.assertEqual(acc.email, email)
        self.assertEqual(acc.password, "pwd")
        self.assertEqual(acc.secret, "JBSWY3DPEHPK3PXP")

    def test_dot_before_at(self) -> None:
        """`local@token.@domain.tld` 这种（含点号+双 @）也要原样保留。"""
        email = "ahlmlaennteobgraunmjfairezl8d00@6g4m4a9i6l3.@cgommail.com"
        acc = parse_line(f"{email}----pwd----JBSWY3DPEHPK3PXP", 1)
        self.assertEqual(acc.email, email)

    def test_multi_at_email_pipe(self) -> None:
        email = "a@b@c.example.com"
        acc = parse_line(f"{email}|pwd|JBSWY3DPEHPK3PXP", 1)
        self.assertEqual(acc.email, email)

    def test_password_with_at_sign(self) -> None:
        """密码里带 @ 不能被当成邮箱抢走位置。"""
        acc = parse_line("user@example.com----p@ss@word----JBSWY3DPEHPK3PXP", 1)
        self.assertEqual(acc.email, "user@example.com")
        self.assertEqual(acc.password, "p@ss@word")

    def test_multi_at_with_note_column(self) -> None:
        email = "a@b@c.example.com"
        acc = parse_line(f"{email}----pwd----JBSWY3DPEHPK3PXP----pro", 1)
        self.assertEqual(acc.email, email)
        self.assertEqual(acc.note, "pro")

    def test_missing_secret(self) -> None:
        with self.assertRaises(ParseError) as ctx:
            parse_line("a@b.com----pwd", 6)
        self.assertIn("2FA", ctx.exception.message)

    def test_not_email(self) -> None:
        with self.assertRaises(ParseError):
            parse_line("not-an-email----pwd----JBSWY3DPEHPK3PXP", 7)

    def test_masked_password(self) -> None:
        acc = parse_line("a@b.com----secretpwd----JBSWY3DPEHPK3PXP", 8)
        self.assertTrue(acc.masked_password.startswith("s"))
        self.assertNotIn("ecretpw", acc.masked_password)


class ParseTextTest(unittest.TestCase):
    def test_multiline_with_errors_and_comments(self) -> None:
        text = "\n".join(
            [
                "# 这是注释",
                "a@b.com----pwd----JBSWY3DPEHPK3PXP",
                "",
                "bad-line",
                "a@b.com----pwd2----KRSXG5CTMVRXEZLU",
                "c@d.com----pwd----MFRGGZDFMZTWQ2LK",
            ]
        )
        accounts, errors = parse_text(text)
        self.assertEqual([a.email for a in accounts], ["a@b.com", "c@d.com"])
        self.assertEqual(len(errors), 2)  # bad-line + 重复邮箱

    def test_empty(self) -> None:
        accounts, errors = parse_text("   \n\n")
        self.assertEqual(accounts, [])
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
