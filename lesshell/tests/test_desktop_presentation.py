"""桌面端展示与安全契约的静态回归。

这些测试不启动 Electron，也不读取真实用户配置；它们锁定三类容易在改版中
丢失的性质：B/操作员双视图边界、仅使用既有回环 API、桌面设置桥接的最小暴露面。
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEMO = HERE.parent
ROOT = DEMO.parent
UI_PATH = DEMO / "gateway_ui.html"
DESKTOP = ROOT / "deploy" / "lesshell-desktop"

EXISTING_UI_MARKERS = (
    "Less Shell",
    "过滤中",
    "@media (max-width:1200px)",
    "Array.isArray(payload.input)",
    "宿主注入",
    "DSH Workspace",
    "/api/projects",
    'id="project-list"',
    'id="view-b"',
    'id="view-operator"',
    "/api/render",
    "record_sha256",
)

ALLOWED_UI_APIS = {
    "/api/state",
    "/api/projects",
    "/api/sessions",
    "/api/session",
    "/api/records",
    "/api/audit",
    "/api/render",
    "/api/declassify",
    "/api/policy",
    "/api/restart",
    "/api/session/edit",
    "/api/session/delete",
}


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def tag_with_id(html: str, element_id: str) -> str:
    match = re.search(rf"<[^>]*\bid=[\"']{re.escape(element_id)}[\"'][^>]*>", html)
    if not match:
        raise AssertionError(f"missing element id={element_id}")
    return match.group(0)


def js_function(html: str, name: str) -> str:
    match = re.search(rf"(?:async\s+)?function\s+{re.escape(name)}\s*\(", html)
    if not match:
        raise AssertionError(f"missing JavaScript function {name}()")
    following = re.search(r"\n(?:async\s+)?function\s+", html[match.end():])
    end = match.end() + following.start() if following else len(html)
    return html[match.start():end]


class GatewayPresentationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = read_text(UI_PATH)

    def test_existing_operator_console_contract_is_preserved(self) -> None:
        for marker in EXISTING_UI_MARKERS:
            with self.subTest(marker=marker):
                self.assertIn(marker, self.html)

    def test_real_overview_data_sessions_and_audit_views_exist(self) -> None:
        for view in ("overview", "data", "sessions", "audit"):
            with self.subTest(view=view):
                self.assertIn(f'data-view="{view}"', self.html)
                self.assertRegex(
                    self.html,
                    rf"<section[^>]*\bid=[\"']view-{view}[\"'][^>]*>",
                )
        for label in ("概览", "数据", "会话", "审计"):
            with self.subTest(label=label):
                self.assertIn(label, self.html)
        self.assertGreaterEqual(len(re.findall(r"<section\b", self.html)), 4)

    def test_symbol_view_is_default_and_truth_switch_is_explicit(self) -> None:
        view_b = tag_with_id(self.html, "view-b")
        self.assertRegex(view_b, r"class=[\"'][^\"']*\bon\b")
        self.assertRegex(
            self.html,
            r"(?:let|var|const)\s+curView\s*=\s*[\"']symbols[\"']",
        )
        self.assertIn("pickView('operator')", self.html)
        self.assertIn("view:curView", self.html)
        self.assertIn("/api/render", self.html)

    def test_dangerous_actions_keep_two_step_confirmation(self) -> None:
        for function in ("pick", "restartGw"):
            with self.subTest(function=function):
                body = js_function(self.html, function)
                self.assertIn("classList.contains('arm')", body)
                self.assertIn("classList.add('arm')", body)
                self.assertRegex(body, r"setTimeout\([^\n]*3000\)")

    def test_ui_uses_only_existing_loopback_api_paths(self) -> None:
        used = set(re.findall(r"/api/[A-Za-z0-9_/-]+", self.html))
        unknown = used - ALLOWED_UI_APIS
        self.assertEqual(unknown, set(), f"unexpected UI API dependencies: {sorted(unknown)}")
        for required in ("/api/state", "/api/audit", "/api/session", "/api/render"):
            self.assertIn(required, used)

    def test_export_is_client_side_and_does_not_require_a_new_endpoint(self) -> None:
        self.assertRegex(self.html, r"\bBlob\b")
        self.assertRegex(self.html, r"URL\.createObjectURL")
        self.assertRegex(self.html, r"\bdownload\b")
        self.assertNotIn("/api/export", self.html)

    def test_audit_export_requires_explicit_confirmation_and_truth_warning(self) -> None:
        body = js_function(self.html, "exportAudit")
        self.assertIn("confirm(", body)
        self.assertIn("真值", body)
        self.assertNotRegex(
            self.html,
            r"(?:onload|DOMContentLoaded)[^\n]*(?:export|download)",
            "export must not start automatically",
        )

    def test_auto_refresh_never_auto_declassifies_operator_view(self) -> None:
        refresh = js_function(self.html, "loadSelectedSession")
        self.assertIn("if(!auto||curView==='symbols')renderRecord()", refresh)
        self.assertIn("detail-stale", refresh)
        selection = js_function(self.html, "selectRecord")
        self.assertIn("if(changed&&curView==='operator'){curView='symbols'", selection)

    def test_ui_has_no_remote_code_fonts_or_unsafe_eval(self) -> None:
        forbidden = (
            r"(?:src|href)\s*=\s*[\"']https?://",
            r"@import\b",
            r"url\([\"']?https?://",
            r"fetch\([\"']https?://",
            r"\beval\s*\(",
            r"new\s+Function\s*\(",
            r"document\.write\s*\(",
            r"javascript:",
        )
        for pattern in forbidden:
            with self.subTest(pattern=pattern):
                self.assertNotRegex(self.html, pattern)

    def test_responsive_and_reduced_motion_are_supported(self) -> None:
        self.assertIn("@media", self.html)
        self.assertIn("prefers-reduced-motion", self.html)

    def test_model_settings_are_opened_through_desktop_bridge(self) -> None:
        self.assertIn("window.lesshellDesktop.openModels()", self.html)
        self.assertRegex(self.html, r"openModels[\s\S]{0,500}(?:桌面|Desktop|设置)")
        self.assertNotRegex(self.html, r"fetch\([\"']/(?:api/)?models")


@unittest.skipUnless(DESKTOP.is_dir(), "桌面资产仅在源码仓库中提供")
class DesktopShellAssetsTest(unittest.TestCase):
    def test_required_runtime_assets_exist(self) -> None:
        for name in ("main.js", "package.json", "config.cjs", "preload.cjs"):
            with self.subTest(name=name):
                self.assertTrue((DESKTOP / name).is_file(), f"missing {name}")

    def test_installer_copies_every_runtime_asset(self) -> None:
        installer = read_text(DESKTOP / "install.sh")
        for name in ("main.js", "package.json", "config.cjs", "preload.cjs"):
            with self.subTest(name=name):
                self.assertIn(name, installer)
        settings_pages = [
            p for p in DESKTOP.glob("*.html")
            if p.name in {"models.html", "settings.html", "model-settings.html"}
        ]
        self.assertTrue(settings_pages, "missing desktop model settings page")
        self.assertTrue(any(p.name in installer for p in settings_pages))
        for page in settings_pages:
            for asset in re.findall(r"(?:src|href)=[\"']([^\"']+)[\"']", read_text(page)):
                if asset.startswith(("http://", "https://", "data:", "#", "/", "mailto:")):
                    continue
                with self.subTest(page=page.name, asset=asset):
                    self.assertTrue((DESKTOP / asset).is_file(), f"missing local asset {asset}")
                    self.assertIn(asset, installer, f"installer does not copy {asset}")

    def test_package_metadata_is_a_private_electron_app(self) -> None:
        import json

        package = json.loads(read_text(DESKTOP / "package.json"))
        self.assertEqual(package.get("main"), "main.js")
        self.assertTrue(package.get("private"))
        self.assertRegex(package.get("version", ""), r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")

    def test_main_window_keeps_context_isolation_and_denies_new_windows(self) -> None:
        main = read_text(DESKTOP / "main.js")
        self.assertRegex(main, r"contextIsolation\s*:\s*true")
        self.assertRegex(main, r"nodeIntegration\s*:\s*false")
        self.assertIn("setWindowOpenHandler", main)
        self.assertIn("action: 'deny'", main.replace('"deny"', "'deny'"))

    def test_main_window_can_open_model_settings_through_preload(self) -> None:
        main = read_text(DESKTOP / "main.js")
        window_block = re.search(r"function\s+createMainWindow\s*\([^)]*\)\s*\{(.*?)\n\}", main, re.S)
        self.assertIsNotNone(window_block)
        self.assertRegex(window_block.group(1), r"webPreferences\s*:\s*\{[^}]*preload\s*:", re.S)
        self.assertIn('ipcMain.handle("lesshell:open-models"', main.replace("'", '"'))

    def test_preload_exposes_only_narrow_desktop_actions(self) -> None:
        preload = read_text(DESKTOP / "preload.cjs")
        self.assertIn("contextBridge", preload)
        self.assertIn("exposeInMainWorld", preload)
        self.assertIn("openModels", preload)
        for forbidden in (
            'require("fs")',
            "require('fs')",
            'require("child_process")',
            "require('child_process')",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, preload)
        exposed = re.search(r"exposeInMainWorld\([^,]+,\s*\{(.*?)\}\s*\)", preload, re.S)
        self.assertIsNotNone(exposed, "preload must expose a literal allowlisted object")
        for forbidden in ("invoke:", "send:", "fs:", "exec:"):
            self.assertNotIn(forbidden, exposed.group(1))
        self.assertNotRegex(exposed.group(1), r":\s*ipcRenderer\b")
        allowed = {
            "openModels", "openLogs", "getShellInfo", "onGatewayStatus", "getConfig",
            "validateConfig", "previewArgs", "saveConfig", "chooseModelFolder",
            "choosePython", "startGateway", "restartGateway", "getStatus", "close", "onStatus",
        }
        exposed_keys = set(re.findall(r"^\s*(\w+)\s*:", exposed.group(1), re.M))
        self.assertLessEqual({"openModels", "openLogs", "restartGateway"}, exposed_keys)
        self.assertLessEqual(exposed_keys, allowed, "preload exposes an overly broad IPC surface")
        referenced = set(re.findall(r"shell\.(\w+)\s*\(", read_text(UI_PATH)))
        referenced.update(re.findall(r"window\.lesshellDesktop\.(\w+)\s*\(", read_text(UI_PATH)))
        self.assertLessEqual(
            referenced,
            allowed,
            "UI references a desktop bridge method outside the minimal allowlist",
        )

    def test_settings_page_is_local_and_never_asks_for_model_secrets(self) -> None:
        candidates = [
            DESKTOP / name
            for name in ("models.html", "settings.html", "model-settings.html")
            if (DESKTOP / name).is_file()
        ]
        self.assertTrue(candidates, "missing settings page")
        for page in candidates:
            html = read_text(page)
            with self.subTest(page=page.name):
                self.assertNotRegex(html, r"(?:src|href)\s*=\s*[\"']https?://")
                self.assertNotRegex(html, r"@import\b")
                self.assertNotRegex(html, r"type=[\"']password[\"']")
                self.assertNotRegex(
                    html,
                    r"name=[\"'](?:api[_-]?key|token|secret|password)[\"']",
                    re.I,
                )


if __name__ == "__main__":
    unittest.main()
