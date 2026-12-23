"""Run with: python3 -m unittest discover -s tests"""
import contextlib
import importlib.util
import io
import os
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "skills", "paystack-launch-check", "scripts", "scan.py")
spec = importlib.util.spec_from_file_location("scan", SCRIPT)
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)

# Built at run time so no key-shaped text is stored in the repository.
FAKE_KEY = "sk_" + "live_" + "a1b2c3d4" * 5

SAFE = r"""
const crypto = require('crypto');
app.post('/webhooks/paystack', express.raw({ type: 'application/json' }), async (req, res) => {
  const header = req.get('Paystack-Signature');
  const expected = crypto.createHmac('sha512', process.env.PAYSTACK_WEBHOOK_SECRET)
    .update(t + '.').update(req.body).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sig))) return res.sendStatus(401);
  const event = JSON.parse(req.body);
  if (event.event !== 'charge.success') return res.sendStatus(200);
  const order = await findOrder(event.data.reference);
  if (event.data.status !== 'success') return res.sendStatus(200);
  if (event.data.amount !== order.amountKobo || event.data.currency !== order.currency) return res.sendStatus(200);
  await db.query("UPDATE orders SET status='paid' WHERE id=$1 AND status='pending'", [order.id]);
  res.sendStatus(200);
});
app.post('/pay', async (req, res) => {
  const order = await loadOrder(req.body.orderId);
  await fetch('https://api.paystack.co/transaction/initialize', { body: JSON.stringify({ amount: order.amountKobo }) });
});
"""


class ScanTest(unittest.TestCase):
    def rules(self, files):
        with tempfile.TemporaryDirectory() as root:
            for name, text in files.items():
                path = os.path.join(root, name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            self.result = scan.scan(root)
        return {f["rule"] for f in self.result["findings"]}

    def test_safe_integration_has_no_findings(self):
        self.assertEqual(self.rules({"server.js": SAFE}), set())
        self.assertTrue(self.result["paystack_code_found"])

    def test_each_safeguard_removed_from_safe_code_is_reported(self):
        cases = [
            ("PS04", "req.get('Paystack-Signature')", "null"),
            ("PS05", ".update(req.body)", ".update(JSON.stringify(req.body))"),
            ("PS06", "Paystack-Signature", "x-paystack-signature"),
            ("PS07", "crypto.timingSafeEqual", "same"),
            ("PS08", "event.data.amount !== order.amountKobo || ", ""),
            ("PS09", " || event.data.currency !== order.currency", ""),
            ("PS10", " AND status='pending'", ""),
        ]
        for rule, old, new in cases:
            with self.subTest(rule):
                self.assertEqual(SAFE.count(old), 1)
                self.assertIn(rule, self.rules({"server.js": SAFE.replace(old, new)}))

    def test_hardcoded_key_is_found_and_masked(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "pay.js"), "w") as fh:
                fh.write(f"const paystack = '{FAKE_KEY}';\n")
            for args in ([root], [root, "--json"]):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(scan.main(args), 0)
                self.assertIn("PS01", out.getvalue())
                self.assertNotIn(FAKE_KEY, out.getvalue())

    def test_placeholder_key_is_ignored(self):
        self.assertNotIn("PS01", self.rules({"a.js": "// paystack sk_" + "live_" + "x" * 30}))

    def test_browser_secret_and_browser_api_call(self):
        code = "'use client'\nfetch('https://api.paystack.co/transaction/initialize', {k: process.env.NEXT_PUBLIC_PAYSTACK_SECRET_KEY})"
        self.assertLessEqual({"PS02", "PS03", "PS13"}, self.rules({"app/pay.tsx": code}))

    def test_amount_from_request(self):
        code = "const { email, amount } = req.body;\npaystack.transaction.initialize({ email, amount: amount * 100 });"
        found = self.rules({"pay.js": code})
        self.assertIn("PS12", found)
        self.assertNotIn("PS13", found)

    def test_verify_checks_only_the_api_call_status(self):
        code = "const r = await get('https://api.paystack.co/transaction/verify/' + ref);\nif (r.status) giveValue();"
        self.assertLessEqual({"PS08", "PS10", "PS11"}, self.rules({"verify.js": code}))

    def test_python_and_php_webhooks(self):
        py = ("def hook(request):\n    sig = request.META['HTTP_X_PAYSTACK_SIGNATURE']\n"
              "    if event == 'charge.success': credit(user)\n")
        php = "<?php $s = $_SERVER['HTTP_X_PAYSTACK_SIGNATURE']; if ($e->event == 'charge.success') { credit(); }"
        for name, code in (("views.py", py), ("hook.php", php)):
            with self.subTest(name):
                found = self.rules({name: code})
                self.assertLessEqual({"PS06", "PS07", "PS08", "PS10"}, found)
                self.assertNotIn("PS04", found)

    def test_commented_out_check_does_not_count(self):
        line = "  if (event.data.amount !== order.amountKobo || event.data.currency !== order.currency) return res.sendStatus(200);"
        self.assertIn(line, SAFE)
        self.assertIn("PS08", self.rules({"server.js": SAFE.replace(line, "  //" + line)}))

    def test_other_code_and_dependencies_are_ignored(self):
        found = self.rules({"a.js": "stripe.on('charge.success')", "node_modules/p/i.js": "paystack charge.success"})
        self.assertEqual(found, set())
        self.assertFalse(self.result["paystack_code_found"])

    def test_tests_and_built_files_are_searched_for_keys_only(self):
        code = "paystack; if (e.event === 'charge.success') give();"
        for name in ("dist/app.js", "__tests__/pay.js", "pay.test.js", "app.min.js"):
            with self.subTest(name):
                self.assertEqual(self.rules({name: code}), set())
                self.assertEqual(self.rules({name: f"{code} '{FAKE_KEY}'"}), {"PS01"})
        self.assertEqual(self.rules({"bundle.js": code + "x" * 3000}), set())

    def test_missing_path(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(scan.main(["/no/such/path"]), 2)


if __name__ == "__main__":
    unittest.main()
