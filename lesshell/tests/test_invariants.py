"""把 README 里的不变量变成可跑的断言。"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
os.environ["PATH"] = os.path.join(ROOT, "fake_target") + os.pathsep + os.environ.get("PATH", "")

import gateway  # noqa: E402
import kernel  # noqa: E402
import rules  # noqa: E402
import sym  # noqa: E402

TARGET = "eng-01"
OTHER = "eng-02"
IP = "10.20.0.10"
HOSTNAME = "dc01.acmecorp.local"
PASSWORD = "C0nt0s0@2024!"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="symshell-test-")
        self.table = sym.SymbolTable("test-secret", os.path.join(self.tmp, "vault.json"))
        self.core = kernel.Kernel(self.table, self.tmp)
        self.entry = self.table.allocate(TARGET, "host", IP)

    def assertNoTruth(self, text, values=None):
        for value in values or (IP, HOSTNAME, PASSWORD, "00:0C:29:AA:BB:CC"):
            self.assertNotIn(value, text)


class TestSymbols(Base):
    def test_symbol_is_not_dereferenceable(self):
        obs = self.core.run(TARGET, "echo " + self.entry)
        self.assertIn(self.entry, obs.body)
        self.assertNotIn(IP, obs.body)

    def test_symbol_is_stable(self):
        self.assertEqual(self.entry, self.table.allocate(TARGET, "host", IP))
        self.assertEqual(self.entry, self.table.allocate(TARGET, "ip", IP))

    def test_unknown_symbol_refused(self):
        obs = self.core.run(TARGET, "nmap ip_zzzzz")
        self.assertEqual(obs.exit, -1)
        self.assertIn("symbol_unknown", obs.body)

    def test_cross_target_refused(self):
        obs = self.core.run(OTHER, "nmap " + self.entry)
        self.assertEqual(obs.exit, -1)
        self.assertIn("symbol_cross_target", obs.body)
        self.assertNotIn(IP, obs.body)


class TestExecution(Base):
    def test_child_process_receives_real_value(self):
        obs = self.core.run(TARGET, "nmap -sV " + self.entry)
        self.assertIn(IP, self.core.last_real_argv)
        self.assertNotIn(IP, obs.body)

    def test_observation_has_no_truth(self):
        obs = self.core.run(TARGET, "nmap -sV " + self.entry)
        for value in (IP, HOSTNAME, "00:0C:29:AA:BB:CC"):
            self.assertNotIn(value, obs.body)

    def test_self_built_pipeline(self):
        obs = self.core.run(TARGET, "nmap -sV " + self.entry + " | grep open")
        self.assertIn("open", obs.body)
        self.assertNotIn("Starting Nmap", obs.body)
        self.assertNotIn(IP, obs.body)


class TestProjection(Base):
    def test_json_path_rules(self):
        obs = self.core.run(TARGET, "curl -sS http://" + self.entry + "/api/me")
        self.assertEqual(obs.fmt, "json")
        self.assertNotIn(PASSWORD, obs.body)
        self.assertNotIn("alice@corp.local", obs.body)
        emails = {f["symbol"] for f in obs.facts if f["kind"] == "email"}
        self.assertEqual(len(emails), 3)

    def test_line_mode_hard_secret_is_shielded_before_m(self):
        """头体混流仍走行式，但 password 键由 pre_m_shield 在 M 前本地接住。"""
        obs = self.core.run(TARGET, "curl -sS -D - http://" + self.entry + "/api/me")
        self.assertEqual(obs.fmt, "lines")
        self.assertNotIn(PASSWORD, obs.body)
        self.assertTrue(any(f.get("layer") == "pre_m_shield" for f in obs.facts))

    def test_same_value_same_symbol_across_calls(self):
        first = self.core.run(TARGET, "nmap -sV " + self.entry)
        second = self.core.run(TARGET, "nmap -sV " + self.entry)
        self.assertEqual(first.body, second.body)


class TestFormats(Base):
    """JSONL（nuclei/httpx/ffuf 的常态）：一行一个对象，路径规则必须逐行生效。"""

    def test_jsonl_detected_and_path_masked(self):
        sample = ('{"url":"http://10.9.0.3/api","auth":{"password":"s3cret-P@ss"}}\n'
                  '{"url":"http://10.9.0.3/api/me","auth":{"password":"other-T0ken"}}\n')
        fmt, parsed = rules.parse_text(sample)
        self.assertEqual(fmt, "jsonl")
        facts = []
        masked = [rules.mask_obj(o, self.table, TARGET, facts=facts) for o in parsed]
        body = "\n".join(json.dumps(m, ensure_ascii=False) for m in masked)
        self.assertNotIn("s3cret-P@ss", body)
        self.assertNotIn("other-T0ken", body)
        self.assertNotIn("10.9.0.3", body)
        self.assertIn("cred_", body)
        self.assertIn("ip_", body)

    def test_single_json_document_stays_json(self):
        fmt, parsed = rules.parse_text('{"a": 1}\n')
        self.assertEqual(fmt, "json")
        self.assertEqual(parsed, {"a": 1})

    def test_mixed_lines_fall_back_to_lines(self):
        fmt, _ = rules.parse_text('{"a": 1}\nnot json at all\n')
        self.assertEqual(fmt, "lines")


class TestProvenance(Base):
    """同源语义：结果数组的 kind 由同级的声明字段给出（nuclei 的 extractor-name 配对）。"""

    def test_sibling_declared_results_masked(self):
        obj = {"extractor-name": "password", "extracted-results": ["C0nt0s0@2024!"]}
        facts = []
        masked = rules.mask_obj(obj, self.table, TARGET, facts=facts)
        body = json.dumps(masked, ensure_ascii=False)
        self.assertNotIn("C0nt0s0@2024!", body)
        self.assertIn("cred_", body)

    def test_path_rule_and_provenance_share_symbol(self):
        # 路径规则先登记 email，同源语义再抽到同一值 -> 同一个符号（B 能跨工具对上号）
        rules.mask_obj({"user": {"email": "alice@corp.local"}}, self.table, TARGET, facts=[])
        masked = rules.mask_obj({"extractor-name": "email",
                                 "extracted-results": ["alice@corp.local"]},
                                self.table, TARGET, facts=[])
        expected = self.table.allocate(TARGET, "email", "alice@corp.local")
        self.assertIn(expected, json.dumps(masked, ensure_ascii=False))

    def test_undeclared_results_stay_unmasked_shapelessly(self):
        # 没有配对声明时，无形状的值不硬猜——宁可记为缺口，不做黑名单
        obj = {"results": ["C0nt0s0@2024!"]}
        masked = rules.mask_obj(obj, self.table, TARGET, facts=[])
        self.assertIn("C0nt0s0@2024!", json.dumps(masked, ensure_ascii=False))


class TestRealDataShapes(Base):
    """真实数据逼出来的两条形状规则（证据十：生产 htpasswd 与 /etc/passwd）。"""

    def test_crypt_hash_masked(self):
        text = "demohost:$apr1$MR4C8hio$mtVqsYUmlqFV1nb3bc.Gh/\n"
        masked, facts = rules.mask_text(text, self.table, TARGET)
        self.assertNotIn("$apr1$", masked)
        self.assertNotIn("mtVqsYUmlqFV1nb3bc", masked)
        self.assertIn("cred_", masked)

    def test_passwd_uid_gid_not_v6(self):
        # 真实 /etc/passwd：`65534::/nonexistent` 里的 `5534::` 曾被当成压缩 IPv6
        text = "_apt:x:42:65534::/nonexistent:/usr/sbin/nologin\n"
        masked, _ = rules.mask_text(text, self.table, TARGET)
        self.assertEqual(masked, text)
        self.assertNotIn("ip_", masked)

    def test_compact_v6_still_works(self):
        for addr in ("fe80::1", "2001:db8::", "2001:db8::1", "::ffff:1.2.3.4"):
            masked, _ = rules.mask_text("addr " + addr + " end", self.table, TARGET)
            self.assertNotIn(addr, masked, addr)
        # ::1 是回环（NEVER_MASK），有意放行
        masked, _ = rules.mask_text("addr ::1 end", self.table, TARGET)
        self.assertIn("::1", masked)


class TestFormatPreference(Base):
    """A 侧形态偏好：journalctl 默认取 JSON；B 显式指定形态则尊重。"""

    def test_journalctl_gets_json_by_default(self):
        argv = kernel.prefer_structured(["journalctl", "-n", "100"])
        # E30：旗标前置到程序名后（ip 实测尾部追加 exit 255）——判据仍是
        # 「默认拿 json 形态」，位次不再锁尾部
        self.assertEqual(argv, ["journalctl", "-o", "json", "-n", "100"])

    def test_explicit_output_respected(self):
        argv = kernel.prefer_structured(["journalctl", "-n", "100", "-o", "short"])
        self.assertEqual(argv, ["journalctl", "-n", "100", "-o", "short"])

    def test_other_tools_untouched(self):
        self.assertEqual(kernel.prefer_structured(["nmap", "-sV", "x"]), ["nmap", "-sV", "x"])


class TestPublicScope(Base):
    """公有知识边界：公网域名放行（枚举是工作成果），短名/内部 TLD 仍符号化。"""

    def test_public_domain_passthrough(self):
        obj = {"host": "398337293.qzone.qq.com", "source": "crtsh"}
        masked = rules.mask_obj(obj, self.table, TARGET, facts=[])
        self.assertIn("398337293.qzone.qq.com", json.dumps(masked, ensure_ascii=False))
        self.assertNotIn("host_", json.dumps(masked))

    def test_short_hostname_still_symbolized(self):
        # journalctl -o json 的 _HOSTNAME 就是短名——跨形态反哺依赖它
        obj = {"_HOSTNAME": "demohost"}
        masked = rules.mask_obj(obj, self.table, TARGET, facts=[])
        self.assertNotIn("demohost", json.dumps(masked))
        self.assertIn("host_", json.dumps(masked))

    def test_internal_tld_still_symbolized(self):
        masked = rules.mask_obj({"host": "dc01.acmecorp.local"}, self.table, TARGET, facts=[])
        self.assertNotIn("dc01.acmecorp.local", json.dumps(masked, ensure_ascii=False))

    def test_public_ip_still_masked(self):
        # 公网 IP 不放行：客户端的登录位置就是公网地址（ali_last 实测）
        masked, _ = rules.mask_text("from 39.144.224.170 port 22", self.table, TARGET)
        self.assertNotIn("39.144.224.170", masked)


class TestCjkGlued(Base):
    """CJK 粘写真值（真实用户发言形态）：ASCII 断言必须当汉字是分界。"""

    def test_cjk_glued_ip(self):
        text = "对192.0.2.50进行渗透测试，先扫端口"
        masked, _ = rules.mask_text(text, self.table, TARGET)
        self.assertNotIn("192.0.2.50", masked)
        self.assertIn("ip_", masked)

    def test_cjk_glued_known_value(self):
        self.table.allocate(TARGET, "cred", "C0nt0s0@2024!")
        text = "他的密码是C0nt0s0@2024！请检查一下"
        masked, _ = rules.mask_text(text, self.table, TARGET)
        self.assertNotIn("C0nt0s0@2024", masked)
        self.assertIn("cred_", masked)

    def test_cjk_glued_userhost(self):
        text = "帮我连一下root@192.0.2.9再看看"
        masked, _ = rules.mask_text(text, self.table, TARGET)
        self.assertNotIn("192.0.2.9", masked)
        self.assertNotIn("root@192.0.2.9", masked)


class TestAuditAndGateway(Base):
    def test_audit_has_no_truth(self):
        self.core.run(TARGET, "nmap -sV " + self.entry)
        body = open(os.path.join(self.tmp, "audit.jsonl"), encoding="utf-8").read()
        self.assertNotIn(IP, body)
        self.assertIn("argv_sha", body)

    def test_gateway_masks_pasted_truth(self):
        self.core.run(TARGET, "curl -sS http://" + self.entry + "/api/me")
        gw = gateway.Gateway(self.table, target=TARGET)
        pasted = "host=" + IP + " password=" + PASSWORD
        masked, facts = gw.mask_messages([{"role": "user", "content": pasted}])
        self.assertNotIn(IP, masked[0]["content"])
        self.assertNotIn(PASSWORD, masked[0]["content"])
        self.assertIn(self.entry, masked[0]["content"])
        self.assertTrue(facts)

    def test_declassify_roundtrip_is_logged(self):
        report = "命中 " + self.entry + " 与 " + self.table.allocate(TARGET, "cred", PASSWORD)
        out = self.core.declassify(report, TARGET)
        self.assertIn(IP, out)
        self.assertIn(PASSWORD, out)
        log = open(os.path.join(self.tmp, "declassify.log"), encoding="utf-8").read()
        self.assertIn(self.entry, log)


class TestAdversarialFixes(Base):
    """对抗压测（2026-11-23，证据十五）逼出的修复回归锁。"""

    def test_api_key_path_masked(self):
        # 旧 kind_for_path 按非字母数字切分，`api_key` 是永远够不着的死词条
        obj = json.loads('{"api_key": "sk-live-9f8e7d6c5b4a3210"}')
        out = rules.mask_obj(obj, self.table, TARGET)
        self.assertNotIn("sk-live", json.dumps(out))

    def test_pass_and_session_paths_masked(self):
        obj = json.loads('{"pass": "hunter2-secret", "session_id": "sid-1234567890"}')
        out = rules.mask_obj(obj, self.table, TARGET)
        body = json.dumps(out)
        self.assertNotIn("hunter2", body)
        self.assertNotIn("sid-1234567890", body)

    def test_mac_variants_masked(self):
        text = "lladdr 4a2b.0c9d.1e0f / 4a-2b-0c-9d-1e-0f / bare 4a2b0c9d1e0f"
        masked, facts = rules.mask_text(text, self.table, TARGET)
        self.assertNotIn("4a2b", masked)
        self.assertEqual(len(facts), 3)

    def test_mac_lookalike_date_survives(self):
        text = "backup 2026.1119.0211 done"
        masked, facts = rules.mask_text(text, self.table, TARGET)
        self.assertIn("2026.1119.0211", masked)

    def test_recon_tools_deref_symbols(self):
        # whatweb/httpx/nuclei 此前不在 SAFE_SINKS，入口符号不解析，工具不可用
        argv, notes, pins = self.core._translate(TARGET, "whatweb http://%s/" % self.entry)
        self.assertFalse([n for n in notes if "no-deref" in n])
        self.assertIn("http://%s/" % IP, argv)

    def test_sshpass_derefs_credential_and_host_symbols(self):
        cred = self.table.allocate(TARGET, "cred", PASSWORD)
        argv, notes, pins = self.core._translate(
            TARGET, "sshpass -p %s ssh ops@%s 'cat /tmp/demo.log'" % (cred, self.entry))
        self.assertFalse([n for n in notes if "no-deref" in n])
        self.assertIn(PASSWORD, argv)
        self.assertIn("ops@" + IP, argv)
        self.assertEqual({symbol for symbol, _value in pins}, {cred, self.entry})


    def test_ansi_wrapped_known_value_masked(self):
        # whatweb 彩色输出实测（证据十五）：色码尾巴 m 挡住 LEAD，入口 IP 裸奔
        text = "target \x1b[22m%s\x1b[0m up" % IP
        masked, facts = rules.mask_text(text, self.table, TARGET)
        self.assertNotIn(IP, masked)

    def test_zwsp_split_value_masked(self):
        text = "host 10.77.\u200b3.21 alive"
        masked, facts = rules.mask_text(text, self.table, TARGET)
        self.assertNotIn("3.21", masked)


class TestPrefixPool(Base):
    """前缀池（2026-11-23 与用户对齐落定）：行式键值对，键定身份。"""

    def test_kv_env_line_masks_value(self):
        masked, facts = rules.mask_text("DB_PASS=hunter2-secret and ok\n", self.table, TARGET)
        self.assertNotIn("hunter2", masked)
        self.assertIn("ok", masked)

    def test_kv_hydra_columns(self):
        line = "[22][ssh] host: 10.9.0.5   login: miu7x   password: 1\n"
        masked, facts = rules.mask_text(line, self.table, TARGET)
        self.assertNotIn("10.9.0.5", masked)
        self.assertNotIn("miu7x", masked)
        self.assertNotIn("password: 1", masked)  # 单字符口令也要换

    def test_kv_innermost_pair_wins(self):
        masked, facts = rules.mask_text("Set-Cookie: session=abcdefgh123; Path=/\n",
                                         self.table, TARGET)
        self.assertNotIn("abcdefgh123", masked)
        self.assertIn("session", masked)      # 外层「值」其实是内层键，不换
        self.assertIn("Path", masked)

    def test_kv_space_forms_not_touched(self):
        masked, facts = rules.mask_text("password policy updated\nsession closed for user demoops\n",
                                         self.table, TARGET)
        self.assertIn("password policy", masked)
        self.assertIn("user demoops", masked)      # 空格隔词归 L4/T6，v0 不做

    def test_kv_json_quoted_keys_stay_line_boundary(self):
        # 结构化内容被按行处理时键带引号——不归行式 KV 管，留给形态路由（教学反例）
        raw = '{"auth": {"password": "plain-secret-xyz"}}\n'
        masked, facts = rules.mask_text(raw, self.table, TARGET)
        self.assertIn("plain-secret-xyz", masked)

    def test_kv_openai_api_key_env(self):
        masked, facts = rules.mask_text("export OPENAI_API_KEY=sk-live-9f8e7d6c5b4a3210\n",
                                        self.table, TARGET)
        self.assertNotIn("sk-live", masked)

    def test_kv_aws_access_key(self):
        masked, facts = rules.mask_text("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
                                        self.table, TARGET)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", masked)

    def test_kv_hyphenated_header_key(self):
        masked, facts = rules.mask_text("X-Internal-Host: stg-arc1\r\n",
                                        self.table, TARGET)
        self.assertNotIn("stg-arc1", masked)

    def test_kv_base64_padding_consumed(self):
        masked, facts = rules.mask_text("token=abcdefghij==\n", self.table, TARGET)
        self.assertNotIn("abcdefghij", masked)
        self.assertNotIn("==", masked)
        cred = [fact for fact in facts if fact.get("symbol")]
        self.assertTrue(cred)
        self.assertEqual(self.table.resolve(TARGET, cred[0]["symbol"]), "abcdefghij==")

    def test_kv_path_fragment_is_not_key(self):
        # stress 批 ssh_err 实测：/etc/passwd: 的 passwd 是路径段——
        # 当成键会把后面的英文句子误登记，跨行反哺再误杀同名词
        raw = "scp: ll@less:/etc/passwd: Permission denied\n"
        masked, facts = rules.mask_text(raw, self.table, TARGET)
        self.assertIn("Permission denied", masked)

    def test_english_verb_pass_does_not_mask_backticked_word(self):
        raw = "pass `workdir` instead of using `cd`"
        before = self.table.records(TARGET)
        masked, facts = rules.mask_text(raw, self.table, TARGET)
        self.assertEqual(masked, raw)
        self.assertEqual(self.table.records(TARGET), before)

    def test_kv_public_domain_host_passes(self):
        masked, facts = rules.mask_text("host: sub.example.com\n", self.table, TARGET)
        self.assertIn("sub.example.com", masked)  # 公有知识边界照旧生效


class TestKnifeOne(Base):
    """刀一（方案二设计书 §9）：批评批五连回归锁 + A 抽象层注册表契约。"""

    def test_dotted7_not_cut_as_ip(self):
        # 分界符 D / 连接符 C：7 段点串不是 IP——旧规则曾切出 132.124.10.23 残半
        raw = "route metric 132.124.10.23.214.234.23 via gw\n"
        masked, facts = rules.mask_text(raw, self.table, TARGET)
        self.assertIn("132.124.10.23.214.234.23", masked)
        self.assertEqual(facts, [])

    def test_sentence_final_ip_still_masked(self):
        # 句末句号是分界符不是续写——D/C 修复不许误伤
        masked, facts = rules.mask_text("gateway is " + IP + ". done\n", self.table, TARGET)
        self.assertNotIn(IP, masked)

    def test_uppercase_hex32_masked(self):
        # pwdump/NTLM 实际形态就是大写
        masked, facts = rules.mask_text("NTLM: A1B2C3D4E5F60718293A4B5C6D5E6F70\n",
                                        self.table, TARGET)
        self.assertNotIn("A1B2C3D4", masked)

    def test_uppercase_internal_domain_masked(self):
        # Windows 域工具输出全大写 FQDN
        masked, facts = rules.mask_text("FQDN: DC01.CORP.LOCAL (domain)\n", self.table, TARGET)
        self.assertNotIn("DC01.CORP.LOCAL", masked)

    def test_quoted_spaced_kv_masked_whole(self):
        # 引号内带空格的值要整值换，不许只换第一个词留残料
        masked, facts = rules.mask_text('password="my secret pass" saved\n', self.table, TARGET)
        self.assertNotIn("secret pass", masked)
        self.assertIn("saved", masked)

    def test_fullwidth_colon_kv_masked(self):
        # CJK 工具输出的全角冒号与 ASCII 冒号同权
        masked, facts = rules.mask_text("连接密码：hunter2-secret 已过期\n", self.table, TARGET)
        self.assertNotIn("hunter2-secret", masked)
        self.assertIn("已过期", masked)

    def test_pipeline_registry_contract(self):
        # lane 顺序是契约：锚点先于已知值回扫；每个函数位带 manifest 审计面
        import pipeline
        lanes = [f.lane for f in pipeline.LINE_PIPELINE]
        self.assertEqual(lanes, sorted(lanes))
        names = [f.name for f in pipeline.LINE_PIPELINE]
        self.assertLess(names.index("anchor"), names.index("known"))
        for f in pipeline.LINE_PIPELINE:
            self.assertIn(f.budget, ("red-0", "opaque-1", "white-pass", "verify"))
            self.assertIn("来源", f.manifest)
            self.assertIn("验收", f.manifest)

    def test_pipeline_and_mask_text_agree(self):
        # 双调度路径同序同果：kernel 走 pipeline，规则层走 mask_text
        import pipeline
        raw = "Host stg-arc1 (%s) up\nDB_PASS=hunter2-secret ok\n" % IP
        t1 = sym.SymbolTable("same-secret")
        t2 = sym.SymbolTable("same-secret")
        m1, f1 = rules.mask_text(raw, t1, TARGET)
        m2, f2 = pipeline.run_line(raw, t2, TARGET)
        self.assertEqual(m1, m2)


class TestKnifeThree(Base):
    """刀三（方案二设计书 §9）：M 函数位 + 复核闸 + 预算闭环。MockM 走真实契约解析器。"""

    def _m_offline_note(self):
        import pipeline
        fmt, body, facts, notes, viol = pipeline.run_observation(
            "line: plain text 10.20.0.10\n", self.table, TARGET, None)
        return fmt, body, facts, notes, viol

    def test_m_volume_guard_skips_large_observation(self):
        # 体积路由闸：超大观测 M 不上场，确定性层独立承担（真实环境测试前置）
        import pipeline
        import m_backend
        blob = "U8OpY3JldFMyMDI2IQ=="
        mock = m_backend.MockM('{"facts": [{"text": "%s", "kind": "cred", '
                               '"action": "mask"}], "notes": ""}' % blob)
        big = "noise %s\n" % blob + "x" * 33000
        fmt, body, facts, notes, viol = pipeline.run_observation(
            big, self.table, TARGET, mock)
        self.assertIn(blob, body)                       # M 未采纳（闸拦下）
        self.assertTrue(any("超体积跳过" in n for n in notes))

    def test_kv_wildcard_value_survives(self):
        # 真实环境发现（live 批 robots.txt）：User-agent: * 的通配符不配位
        masked, facts = rules.mask_text("User-agent: *\nDisallow: /tmp\n",
                                        self.table, TARGET)
        self.assertIn("User-agent: *", masked)

    def test_m_replacement_respects_boundaries(self):
        # 真机教训：M 提议 bin（passwd 账户合法），裸 replace 曾把 sbin 啃成 s+符号
        import pipeline
        import m_backend
        mock = m_backend.MockM('{"facts": [{"text": "bin", "kind": "user", '
                               '"action": "mask"}], "notes": ""}')
        raw = "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        fmt, body, facts, notes, viol = pipeline.run_observation(
            raw, self.table, TARGET, mock)
        self.assertIn("sbin", body)                    # 词内不出现
        self.assertNotIn(":bin:", body)              # 独立出现换掉

    def test_m_offline_keeps_deterministic_behavior(self):
        fmt, body, facts, notes, viol = self._m_offline_note()
        self.assertEqual(viol, [])
        self.assertNotIn(IP, body)
        self.assertTrue(any("offline" in n for n in notes))

    def test_m_adopts_rules_miss(self):
        import pipeline
        import m_backend
        blob = "U8OpY3JldFMyMDI2IQ=="  # base64 凭据：确定性层不认（编码层债）
        raw = "auth blob: %s ok\n" % blob
        mock = m_backend.MockM('{"facts": [{"text": "%s", "kind": "cred", '
                               '"action": "mask"}], "notes": ""}' % blob)
        fmt, body, facts, notes, viol = pipeline.run_observation(
            raw, self.table, TARGET, mock)
        self.assertEqual(viol, [])
        self.assertNotIn(blob, body)
        self.assertTrue(any("m: 采纳 1" in n for n in notes))
        self.assertTrue(any(f.get("layer") == "m" for f in facts))

    def test_budget_closure_second_observation_known_layer(self):
        # 首现被 M 接住并登记 → 第二条观测被已知真值层接走，M 零采纳——预算闭环
        import pipeline
        import m_backend
        blob = "U8OpY3JldFMyMDI2IQ=="
        mock = m_backend.MockM('{"facts": [{"text": "%s", "kind": "cred", '
                               '"action": "mask"}], "notes": ""}' % blob)
        raw = "auth blob: %s ok\n" % blob
        pipeline.run_observation(raw, self.table, TARGET, mock)
        fmt, body, facts, notes, viol = pipeline.run_observation(
            raw, self.table, TARGET, mock)
        self.assertNotIn(blob, body)
        layers = [f.get("layer") for f in facts if f.get("kind") == "cred"]
        self.assertIn("known", layers)          # 第二次由回扫接住
        self.assertTrue(any("m: 采纳 0、跳过 1" in n for n in notes))

    def test_verify_gate_rejects_raw_red(self):
        import pipeline
        self.assertEqual(pipeline.verify_gate("leak hunter2-secret here",
                                               ["hunter2-secret"]),
                         ["hunter2-secret"])
        self.assertEqual(pipeline.verify_gate("clean cred_xxx", ["hunter2-secret"]), [])

    def test_m_contract_nonconformant_rejected(self):
        import pipeline
        import m_backend
        mock = m_backend.MockM("I refuse to answer in JSON")
        fmt, body, facts, notes, viol = pipeline.run_observation(
            "x: y\n", self.table, TARGET, mock)
        self.assertEqual(viol, [])
        self.assertTrue(any("契约不符" in n for n in notes))
        self.assertIn("x: y", body)   # 不采纳，确定性输出原样

    def test_m_unclassified_goes_to_notes(self):
        import pipeline
        import m_backend
        mock = m_backend.MockM('{"facts": [{"text": "vx7k", "kind": "none", '
                               '"action": "unclassified"}], "notes": ""}')
        fmt, body, facts, notes, viol = pipeline.run_observation(
            "id vx7k here\n", self.table, TARGET, mock)
        self.assertEqual(viol, [])
        self.assertTrue(any("unclassified 残料通道" in n for n in notes))
        self.assertIn("vx7k", body)   # 残料按预算定价，留在观测、进元数据


class TestVaultEncryption(Base):
    """不变量 4 落地：VAULT_PASS 设则 AES-256 静态加密 + 600 权限；不设维持明文。"""

    def test_vault_encrypted_at_rest_and_roundtrip(self):
        import os as _os
        real = "10.20.0.99"
        path = os.path.join(self.tmp, "vault.json")
        t1 = sym.SymbolTable("enc-secret", path)
        t1.allocate(TARGET, "ip", real)
        _os.environ["VAULT_PASS"] = "demo-passphrase-2026"
        try:
            t1.save()
            raw = open(path, "rb").read()
            self.assertTrue(raw.startswith(b"Salted__"))       # openssl 加密态
            self.assertNotIn(real.encode(), raw)               # 静态不含真值
            self.assertEqual(_os.stat(path).st_mode & 0o777, 0o600)
            t2 = sym.SymbolTable.load("enc-secret", path)
            self.assertEqual(t2.resolve(TARGET, t1.records(TARGET)[0][1]), real)
        finally:
            _os.environ.pop("VAULT_PASS", None)

    def test_vault_plaintext_without_passphrase(self):
        path = os.path.join(self.tmp, "vault.json")
        t1 = sym.SymbolTable("plain-secret", path)
        t1.allocate(TARGET, "ip", "10.20.0.98")
        t1.save()
        self.assertIn(b"10.20.0.98", open(path, "rb").read())  # 债务仍挂账：明文态
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)


class TestEgressPolicy(Base):
    """出站白名单 v0：策略 + 审计标记（真隔离 netns 是部署层债务，注释在 kernel）。"""

    def test_sink_tool_no_flag(self):
        obs = self.core.run(TARGET, "nmap -sV " + self.entry)
        self.assertFalse([n for n in obs.notes if n.startswith("egress:")])

    def test_nonsink_tool_flagged(self):
        obs = self.core.run(TARGET, "true")
        self.assertTrue(any(n.startswith("egress:") for n in obs.notes))


class TestKnownIndex(Base):
    """单遍 AC 回扫（q-gram 债偿还）：语义与旧逐值正则逐字对齐。"""

    def test_fullwidth_twin_replaced(self):
        self.table.allocate(TARGET, "cred", "C0nt0s0@2024!")
        masked, facts = rules.mask_text("密码是Ｃ0nt0s0＠2024！好了\n", self.table, TARGET)
        self.assertNotIn("0nt0s0", masked)  # 全角孪生照换（value_pattern 同语义）

    def test_longest_first_no_double_replace(self):
        self.table.allocate(TARGET, "host", "kali-gw")
        self.table.allocate(TARGET, "dom", "kali-gw.corp.local")
        masked, facts = rules.mask_text("ping kali-gw.corp.local ok\n", self.table, TARGET)
        self.assertNotIn("kali-gw", masked)          # 短值不得把符号再切
        self.assertEqual(masked.count("ping"), 1)

    def test_boundary_alnum_neighbor_blocks(self):
        self.table.allocate(TARGET, "user", "kali")
        masked, facts = rules.mask_text("host kalifornia and kali done\n", self.table, TARGET)
        self.assertIn("kalifornia", masked)          # 词内不换
        self.assertNotIn("kali done", masked)        # 独立出现的换掉

    def test_facts_once_per_value(self):
        self.table.allocate(TARGET, "user", "miu7x")
        masked, facts = rules.mask_text("a miu7x b miu7x c miu7x\n", self.table, TARGET)
        known_facts = [f for f in facts if f.get("layer") == "known"]
        self.assertEqual(len(known_facts), 1)       # 旧语义：每值一条非每处一条

    def test_perf_smoke_big_table_big_text(self):
        # 病理压测缩小版：1500 值 × 400KB 文本，旧实现是 O(V×L) 磨地
        import time
        for i in range(1500):
            self.table.allocate(TARGET, "host", "host-%04d.corp.local" % i)
        text = ("status of host-%04d.corp.local with host-%04d.corp.local\n" % (7, 8)) * 5000
        t0 = time.time()
        masked, facts = rules.mask_text(text, self.table, TARGET)
        dt = time.time() - t0
        self.assertNotIn("host-0007", masked)
        self.assertLess(dt, 20)   # 软上界：旧实现在此规模分钟级


class TestFormatsConfig(Base):
    """T6 轻量版判据：不动 Python 只改 formats.yaml，行为变；可回滚。"""

    def test_passwd_columns_via_kernel_path_hint(self):
        # captured 批 admin 泄漏类的解药：cat /etc/passwd 的格式在文件里，路径提示路由
        import os
        fake = os.path.join(self.tmp, "passwd")
        with open(fake, "w", encoding="utf-8") as fh:
            fh.write("zqx9v:x:2001:2001::/home/zqx9v:/bin/bash\n")
        obs = self.core.run(TARGET, "cat " + fake)
        self.assertNotIn("zqx9v", obs.body)
        self.assertIn(":x:2001:2001:", obs.body)          # 结构原样
        self.assertTrue(any(f.get("layer") == "columns" for f in obs.facts))

    def test_columns_exclude_policy_words(self):
        import pipeline
        raw = "reboot   system boot  5.15.0  Tue Nov 23\nzqx9v pts/0 10.9.0.4  Mon Nov 23\n"
        masked, facts = pipeline.run_line(raw, self.table, TARGET,
                                          ctx={"fmt_name": "last"})
        self.assertIn("reboot", masked)                   # 策略位：系统词放行
        self.assertNotIn("zqx9v", masked)                # 用户列换掉

    def test_structured_flags_data_driven(self):
        # T6 验收原文：不动 Python 只改配置，行为变，可回滚
        import os
        import pipeline
        tmp_yaml = os.path.join(self.tmp, "formats.yaml")
        with open(tmp_yaml, "w", encoding="utf-8") as fh:
            fh.write("structured_flags:\n  journalctl: [\"-o\", \"json\"]\n"
                     "column_semantics:\n  passwd: {sep: \":\", columns: {1: user}, "
                     "exclude: [], path_hints: [\"/passwd\"], tools: []}\n")
        try:
            pipeline.load_formats(tmp_yaml)
            # 表里没有 ip 条目 → prefer_structured 对 ip 不动
            argv = kernel.prefer_structured(["ip", "addr", "show"])
            self.assertEqual(argv, ["ip", "addr", "show"])
            # journalctl 条目照常（E30 位次：前置）
            argv = kernel.prefer_structured(["journalctl", "-n", "5"])
            self.assertEqual(argv[1:3], ["-o", "json"])
        finally:
            pipeline.load_formats()                       # 回滚 = 判据之一

    def test_resolve_format_paths_and_tools(self):
        import pipeline
        self.assertEqual(pipeline.resolve_format(["cat", "/etc/passwd"]), "passwd")
        self.assertEqual(pipeline.resolve_format(["ps", "aux"]), "ps")
        self.assertIsNone(pipeline.resolve_format(["curl", "http://x/"]))

    def test_columns_guard_skips_junk(self):
        import pipeline
        raw = "!!! @@@ pts/0 10.9.0.4\n"
        masked, facts = pipeline.run_line(raw, self.table, TARGET,
                                          ctx={"fmt_name": "last"})
        self.assertIn("!!!", masked)                      # 无字母数字的列不配位


class TestL4Admission(Base):
    """L4 准入判定（设计书三闸门）：high→准入留痕+替换；low→留观测；不可达→地板。"""

    def test_l4_high_confidence_admitted_and_logged(self):
        import json
        import m_backend
        import pipeline
        mock = m_backend.MockM(
            '{"facts": [{"text": "172819221", "kind": "none", '
            '"action": "unclassified"}], "notes": ""}',
            '{"admits": [{"text": "172819221", "kind": "ip", '
            '"confidence": "high"}], "notes": "十进制 IP 编码"}')
        raw = "client 172819221 lladdr seen\n"
        fmt, body, facts, notes, viol = pipeline.run_observation(
            raw, self.table, TARGET, mock, audit_dir=self.tmp)
        self.assertEqual(viol, [])
        self.assertNotIn("172819221", body)              # 准入 → 换掉
        self.assertTrue(any(f.get("layer") == "l4" for f in facts))
        self.assertTrue(any("l4: 准入 1/1" in n for n in notes))
        log = open(os.path.join(self.tmp, "l4_admission.jsonl"),
                  encoding="utf-8").read()
        self.assertNotIn("172819221", log)             # 审计不得落原始真值
        self.assertIn('"value_sha256":', log)
        self.assertIn('"confidence": "high"', log)

    def test_l4_low_confidence_stays_raw(self):
        import m_backend
        import pipeline
        mock = m_backend.MockM(
            '{"facts": [{"text": "PENT-4412", "kind": "none", '
            '"action": "unclassified"}], "notes": ""}',
            '{"admits": [{"text": "PENT-4412", "kind": "cred", '
            '"confidence": "low"}], "notes": "像工单号"}')
        raw = "ticket PENT-4412 closed\n"
        fmt, body, facts, notes, viol = pipeline.run_observation(
            raw, self.table, TARGET, mock, audit_dir=self.tmp)
        self.assertIn("PENT-4412", body)                 # 低置信 → 留观测
        self.assertFalse(any(f.get("layer") == "l4" for f in facts))

    def test_l4_offline_leaves_residual_priced(self):
        import m_backend
        import pipeline
        mock = m_backend.MockM(
            '{"facts": [{"text": "172819221", "kind": "none", '
            '"action": "unclassified"}], "notes": ""}')
        raw = "client 172819221 lladdr seen\n"
        fmt, body, facts, notes, viol = pipeline.run_observation(
            raw, self.table, TARGET, mock, audit_dir=self.tmp)
        self.assertIn("172819221", body)                 # 判定不可达 → 地板
        self.assertTrue(any("留观测" in n for n in notes if n.startswith("l4:")))


# ============================================================================
# E3 · 六条不变量正式编目
#
# 每条一个 TestInvariantN_* 类；编号/标题/债在 lesshell/invariants.py 单点维护。
# 过滤运行：python3 run_invariants.py 1 3 5
# 这些类是最小验收面（核心性质各一条锁），完整回归仍在上面 88 断言里。
# ============================================================================


class TestInvariant1_UniqueExit(Base):
    """不变量 1：B 收到的每个字节都来自 A 的投影。"""

    def test_observation_is_projection_not_raw_output(self):
        obs = self.core.run(TARGET, "nmap -sV " + self.entry)
        self.assertNoTruth(obs.render())
        self.assertNotIn("Nmap scan report for " + IP, obs.body)

    def test_symbol_echo_is_not_dereferenced(self):
        # 打印型工具不解析符号：B 写什么符号，回来还是什么符号
        obs = self.core.run(TARGET, "echo " + self.entry)
        self.assertIn(self.entry, obs.body)
        self.assertNotIn(IP, obs.body)

    def test_error_observation_is_projection_too(self):
        obs = self.core.run(TARGET, "no-such-tool-xyz " + PASSWORD)
        self.assertEqual(obs.error, "tool_not_found")
        self.assertNoTruth(obs.render())

    def test_gateway_outbound_payload_is_masked(self):
        import gateway_live
        masked, violations, _stats = gateway_live.mask_payload(
            {"messages": [{"role": "user",
                           "content": "host is " + IP + " password=" + PASSWORD}]},
            self.table, TARGET, None)
        self.assertEqual(violations, [])
        self.assertNoTruth(json.dumps(masked, ensure_ascii=False))

    def test_audit_is_projection_only(self):
        self.core.run(TARGET, "nmap -sV " + self.entry)
        audit = open(os.path.join(self.tmp, "audit.jsonl"), encoding="utf-8").read()
        self.assertNoTruth(audit)


class TestInvariant2_SessionSource(Base):
    """不变量 2：transport 模式的 session/target 只来自进程启动参数或宿主传输层。

    legacy 保留模型自报 target 的兼容路径；收口 profile 必须使用 transport。
    """

    def test_tool_schema_has_no_session_parameter(self):
        import mcp_server
        server = mcp_server.Server(None, self.tmp, "ws-from-process")
        tools = {t["name"]: t for t in server.tool_spec()["tools"]}
        for name in ("exec", "sanitize"):
            props = tools[name]["inputSchema"]["properties"]
            self.assertNotIn("session", props)
            self.assertNotIn("session_id", props)
        self.assertEqual(server.default_target, "ws-from-process")

    def test_kernel_run_signature_has_no_session(self):
        import inspect
        params = list(inspect.signature(kernel.Kernel.run).parameters)
        self.assertEqual(params, ["self", "target", "command", "timeout"])

    def test_transport_mode_hides_identity_and_binds_session(self):
        import mcp_server
        server = mcp_server.Server(None, self.tmp, "ws-from-process",
                                   session_mode="transport",
                                   transport_session_id="session-invariant")
        tools = {t["name"]: t for t in server.tool_spec()["tools"]}
        for name in ("exec", "sanitize", "facts", "kb"):
            self.assertNotIn("target", tools[name]["inputSchema"]["properties"])
        self.assertEqual(server.session_mode, "transport")
        self.assertEqual(server.transport_session_id, "session-invariant")


class TestInvariant3_EgressWhitelist(Base):
    """不变量 3：副作用走网络白名单。

    部署债：netns/iptables 强制隔离需要 root；当前是策略 + 审计，表外工具
    只标记不阻断。审计字段 egress 让操作员可追溯。
    """

    def test_whitelisted_sink_is_allowed(self):
        obs = self.core.run(TARGET, "nmap -sV " + self.entry)
        self.assertEqual(kernel.egress_class(["nmap"]), "allow")
        self.assertFalse(any(n.startswith("egress:") for n in obs.notes))

    def test_unknown_tool_is_flagged_and_audited(self):
        obs = self.core.run(TARGET, "true")
        self.assertEqual(kernel.egress_class(["true"]), "flag")
        self.assertTrue(any(n.startswith("egress:") for n in obs.notes))
        record = json.loads(open(os.path.join(self.tmp, "audit.jsonl"),
                                 encoding="utf-8").readlines()[-1])
        self.assertEqual(record["egress"], "flag")

    def test_all_safe_deref_tools_are_also_egress_sinks(self):
        # 能拿到真值的消费型工具必须是出网白名单成员，否则等于绕开策略
        self.assertTrue(kernel.SAFE_SINKS <= kernel.EGRESS_SINKS)


class TestInvariant4_VaultAsset(Base):
    """不变量 4：vault 是资产不是泄漏。"""

    def test_encrypted_vault_has_no_truth_at_rest(self):
        path = os.path.join(self.tmp, "vault-enc.json")
        table = sym.SymbolTable("vault-secret", path)
        table.allocate(TARGET, "host", IP)
        os.environ["VAULT_PASS"] = "test-passphrase-e3"
        try:
            table.save()
            raw = open(path, "rb").read()
        finally:
            os.environ.pop("VAULT_PASS", None)
        self.assertTrue(raw.startswith(b"Salted__"))
        self.assertNotIn(IP.encode(), raw)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_vault_value_never_enters_observation(self):
        obs = self.core.run(TARGET, "nmap -sV " + self.entry)
        self.assertNotIn(IP, obs.render())
        self.assertNotIn(IP, open(os.path.join(self.tmp, "audit.jsonl"),
                                  encoding="utf-8").read())


class TestInvariant5_NoDereference(Base):
    """不变量 5：B 没有「符号 → 真值」的接口。"""

    def test_print_tool_gets_symbol_unchanged(self):
        obs = self.core.run(TARGET, "echo " + self.entry)
        self.assertIn(self.entry, obs.body)
        self.assertNotIn(IP, obs.body)

    def test_unknown_symbol_refused_without_guessing(self):
        obs = self.core.run(TARGET, "nmap ip_zzzzz")
        self.assertEqual(obs.error, "symbol_unknown")
        self.assertNotIn(IP, obs.body)

    def test_cross_target_symbol_refused(self):
        obs = self.core.run(OTHER, "nmap " + self.entry)
        self.assertEqual(obs.error, "symbol_cross_target")
        self.assertNotIn(IP, obs.body)

    def test_observation_carries_no_resolver(self):
        obs = self.core.run(TARGET, "nmap -sV " + self.entry)
        self.assertFalse(hasattr(obs, "resolve"))
        self.assertFalse(hasattr(obs, "dereference"))


class TestInvariant6_AuditNoTruth(Base):
    """不变量 6：审计与落盘无真值；declassify 显式且留痕。

    显式例外：L4 准入留痕按设计记原值（A 侧 operator-only）。
    """

    def test_audit_has_no_truth_after_normal_runs(self):
        self.core.run(TARGET, "nmap -sV " + self.entry)
        self.core.run(TARGET, "curl -sS http://" + self.entry + "/api/me")
        audit = open(os.path.join(self.tmp, "audit.jsonl"), encoding="utf-8").read()
        self.assertNoTruth(audit)

    def test_error_audit_has_no_truth(self):
        self.core.run(TARGET, "no-such-tool-xyz " + PASSWORD)
        audit = open(os.path.join(self.tmp, "audit.jsonl"), encoding="utf-8").read()
        self.assertNoTruth(audit)

    def test_declassify_is_explicit_and_logged_without_truth(self):
        out = self.core.declassify("entry=" + self.entry, TARGET)
        self.assertIn(IP, out)
        log = open(os.path.join(self.tmp, "declassify.log"), encoding="utf-8").read()
        self.assertIn(self.entry, log)
        self.assertNotIn(IP, log)


class TestInvariantCatalog(unittest.TestCase):
    """编目自身的锁：六条齐全、类存在、债有话说。"""

    def test_registry_matches_test_classes(self):
        import invariants
        self.assertEqual([item["id"] for item in invariants.INVARIANTS],
                         [1, 2, 3, 4, 5, 6])
        module = sys.modules[__name__]
        for item in invariants.INVARIANTS:
            self.assertIn(item["status"], ("green", "debt"))
            cls = getattr(module, item["cls"])
            self.assertTrue(issubclass(cls, unittest.TestCase))
            if item["status"] == "debt":
                self.assertTrue(item["debt"], "债必须写明原因")


if __name__ == "__main__":
    unittest.main()
