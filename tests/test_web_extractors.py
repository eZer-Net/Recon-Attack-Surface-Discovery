"""Static extraction tests: HTML, JS, JSON, CSS, source maps, robots, sitemap."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.web_discovery import extractors

PAGE_URL = "https://example.test/pages/index.html"


class HtmlExtractorTests(unittest.TestCase):
    def test_navigation_links_are_resolved_and_classified(self):
        html = """
        <a href="/about">About</a>
        <a href="https://external.example.org/x">Ext</a>
        <a href="#section">Anchor</a>
        <a href="mailto:info@example.test">Mail</a>
        <area href="/map-area">
        <iframe src="/embed"></iframe>
        """
        parsed = extractors.extract_html(html, PAGE_URL)
        nav_urls = [item["url"] for item in parsed["navigation"]]
        self.assertIn("https://example.test/about", nav_urls)
        self.assertIn("https://external.example.org/x", nav_urls)
        self.assertIn("https://example.test/map-area", nav_urls)
        self.assertIn("https://example.test/embed", nav_urls)
        self.assertNotIn("mailto:info@example.test", nav_urls)
        elements = {item["element"] for item in parsed["navigation"]}
        self.assertIn("a[href]", elements)
        self.assertIn("area[href]", elements)
        self.assertIn("iframe[src]", elements)

    def test_base_url_rewrites_relative_links(self):
        html = '<base href="https://cdn.example.test/app/"><script src="main.js"></script>'
        parsed = extractors.extract_html(html, PAGE_URL)
        self.assertEqual(parsed["base-url"], "https://cdn.example.test/app/")
        self.assertEqual(parsed["artifacts"][0]["url"], "https://cdn.example.test/app/main.js")

    def test_script_and_stylesheet_are_artifacts(self):
        html = """
        <script src="/app.js"></script>
        <script src="/data.json" type="application/ld+json"></script>
        <link rel="stylesheet" href="/style.css">
        <link rel="alternate" type="application/rss+xml" href="/feed.xml">
        """
        parsed = extractors.extract_html(html, PAGE_URL)
        by_url = {item["url"]: item for item in parsed["artifacts"]}
        self.assertEqual(by_url["https://example.test/app.js"]["kind"], "script")
        self.assertEqual(by_url["https://example.test/data.json"]["kind"], "jsonld")
        self.assertEqual(by_url["https://example.test/style.css"]["kind"], "stylesheet")
        self.assertEqual(by_url["https://example.test/feed.xml"]["kind"], "xml")

    def test_images_and_sources_are_resources_not_navigation(self):
        html = """
        <img src="/logo.png">
        <source src="/hero.webp">
        <link rel="icon" href="/favicon.ico">
        """
        parsed = extractors.extract_html(html, PAGE_URL)
        resource_urls = [item["url"] for item in parsed["resources"]]
        self.assertIn("https://example.test/logo.png", resource_urls)
        self.assertIn("https://example.test/hero.webp", resource_urls)
        self.assertIn("https://example.test/favicon.ico", resource_urls)
        self.assertEqual(parsed["navigation"], [])

    def test_inline_script_and_jsonld_are_captured(self):
        html = """
        <script>var host = "api.example.test";</script>
        <script type="application/ld+json">{"url": "https://example.test/ld"}</script>
        <script type="module">import x from "/mod.js";</script>
        """
        parsed = extractors.extract_html(html, PAGE_URL)
        self.assertEqual(len(parsed["inline-scripts"]), 2)
        self.assertIn("api.example.test", parsed["inline-scripts"][0])
        self.assertEqual(len(parsed["jsonld"]), 1)
        self.assertIn("https://example.test/ld", parsed["jsonld"][0])

    def test_forms_are_declared_not_submitted(self):
        html = '<form action="/api/subscribe" method="post"><input name="email"></form>'
        parsed = extractors.extract_html(html, PAGE_URL)
        self.assertEqual(parsed["forms"], [{"action": "https://example.test/api/subscribe", "method": "post"}])

    def test_meta_refresh_is_detected(self):
        html = '<meta http-equiv="refresh" content="3; url=/next-page">'
        parsed = extractors.extract_html(html, PAGE_URL)
        self.assertEqual(parsed["meta-refresh"], "3; url=/next-page")

    def test_broken_html_does_not_crash(self):
        parsed = extractors.extract_html("<a href='/unclosed<div<script>x", PAGE_URL)
        self.assertIsInstance(parsed["navigation"], list)


class JavaScriptExtractorTests(unittest.TestCase):
    def test_absolute_urls_and_protocol_relative(self):
        js = 'fetch("https://api.example.test/v1");var u = "http://legacy.example.test/old";var p = "//cdn.example.test/lib.js";'
        parsed = extractors.extract_javascript(js, PAGE_URL)
        self.assertIn("https://api.example.test/v1", parsed["urls"])
        self.assertIn("http://legacy.example.test/old", parsed["urls"])
        self.assertIn("https://cdn.example.test/lib.js", parsed["urls"])

    def test_configuration_hosts_are_extracted(self):
        js = 'var cfg = {api: "api.example.test", cdn: "cdn.example.test", region: "eu-1"};'
        parsed = extractors.extract_javascript(js, PAGE_URL)
        self.assertIn("api.example.test", parsed["hosts"])
        self.assertIn("cdn.example.test", parsed["hosts"])
        self.assertNotIn("eu-1", parsed["hosts"])

    def test_file_names_are_not_hosts(self):
        js = 'loadScript("app.min.js");loadStyle("theme.css");'
        parsed = extractors.extract_javascript(js, PAGE_URL)
        self.assertEqual(parsed["hosts"], [])

    def test_paths_are_recorded_as_declarations(self):
        js = 'const routes = ["/api/v1/health", "/admin/dashboard"];'
        parsed = extractors.extract_javascript(js, PAGE_URL)
        self.assertEqual(parsed["paths"], ["/api/v1/health", "/admin/dashboard"])

    def test_websocket_references(self):
        js = 'connect("wss://rt.example.test/socket");var ws = "ws://legacy.example.test/ws";'
        parsed = extractors.extract_javascript(js, PAGE_URL)
        self.assertIn("wss://rt.example.test/socket", parsed["websocket"])
        self.assertIn("ws://legacy.example.test/ws", parsed["websocket"])

    def test_sourcemap_directives(self):
        js = '//# sourceMappingURL=/app.js.map\n/*# sourceMappingURL=secondary.map */'
        parsed = extractors.extract_javascript(js, PAGE_URL)
        self.assertIn("/app.js.map", parsed["sourcemaps"])
        self.assertIn("secondary.map", parsed["sourcemaps"])

    def test_dynamic_expressions_are_not_invented(self):
        js = 'var base = window.location.origin + "/api/";fetch(base + endpoint);'
        parsed = extractors.extract_javascript(js, PAGE_URL)
        self.assertEqual(parsed["urls"], [])
        self.assertEqual(parsed["hosts"], [])


class JsonExtractorTests(unittest.TestCase):
    def test_address_fields_are_collected(self):
        payload = '{"apiUrl": "https://api.example.test", "cdnHost": "cdn.example.test", "list": ["a.example.test"]}'
        parsed = extractors.extract_json_payload(payload, PAGE_URL)
        # Bare origins are canonicalized with a root path, like every URL.
        self.assertIn("https://api.example.test/", parsed["urls"])
        self.assertIn("cdn.example.test", parsed["hosts"])
        self.assertIn("a.example.test", parsed["hosts"])

    def test_templates_and_tests_are_excluded(self):
        payload = '{"host": "${HOST}", "server": "changeme.example.test", "id": "a1b2c3d4e5f6a7b8", "local": "localhost"}'
        parsed = extractors.extract_json_payload(payload, PAGE_URL)
        self.assertEqual(parsed["hosts"], [])
        self.assertIn("template-value", parsed["excluded"])
        self.assertIn("test-value", parsed["excluded"])
        self.assertIn("identifier-like", parsed["excluded"])

    def test_nested_walk_with_limits(self):
        deep = {"level": 1}
        node = deep
        for level in range(10):
            node = {"child": node}
        payload = {"root": node, "url": "https://example.test/flag"}
        parsed = extractors.extract_json_payload(payload, PAGE_URL, max_depth=3, max_nodes=50)
        self.assertIn("https://example.test/flag", parsed["urls"])
        self.assertIn("limits", parsed["excluded"])

    def test_unparseable_json_is_counted(self):
        parsed = extractors.extract_json_payload("{not json", PAGE_URL)
        self.assertEqual(parsed["urls"], [])
        self.assertEqual(parsed["excluded"], {"unparseable": 1})

    def test_secrets_values_are_not_redacted_but_not_needed(self):
        payload = '{"apiUrl": "https://api.example.test", "apiKey": "super-secret"}'
        parsed = extractors.extract_json_payload(payload, PAGE_URL)
        # Credential VALUES are never treated as address data.
        self.assertNotIn("super-secret", parsed["urls"])
        self.assertNotIn("super-secret", parsed["hosts"])


class CssExtractorTests(unittest.TestCase):
    def test_imports_and_resources(self):
        css = "@import url('/theme.css');\n@import 'other.css';\nbody { background: url('/bg.png'); font: url(https://fonts.example.test/f.woff2); }"
        parsed = extractors.extract_css(css, "https://example.test/style.css")
        self.assertEqual(parsed["imports"], ["https://example.test/theme.css", "https://example.test/other.css"])
        self.assertIn("https://example.test/bg.png", parsed["resources"])
        self.assertIn("https://fonts.example.test/f.woff2", parsed["resources"])

    def test_data_urls_are_ignored(self):
        css = "body { background: url(data:image/png;base64,AAAA); }"
        parsed = extractors.extract_css(css, "https://example.test/style.css")
        self.assertEqual(parsed["resources"], [])


class SourceMapExtractorTests(unittest.TestCase):
    def test_valid_map_parses_sources_and_contents(self):
        import json as json_module
        payload = {
            "version": 3,
            "sources": ["../src/app.ts", "https://cdn.example.test/lib.ts"],
            "sourcesContent": ["var u = 'deep.example.test';"],
            "mappings": "AAAA",
        }
        parsed = extractors.extract_source_map(json_module.dumps(payload), "https://example.test/app.js.map")
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["sources"], ["../src/app.ts", "https://cdn.example.test/lib.ts"])
        self.assertEqual(parsed["external"], ["https://cdn.example.test/lib.ts"])
        self.assertEqual(parsed["contents"], ["var u = 'deep.example.test';"])

    def test_octet_stream_style_payload_is_still_a_map(self):
        import json as json_module
        payload = {"version": 3, "sources": ["a.ts"], "mappings": "AAAA"}
        parsed = extractors.extract_source_map(json_module.dumps(payload), "https://example.test/app.js.map")
        self.assertTrue(parsed["valid"])

    def test_invalid_payload_is_rejected(self):
        parsed = extractors.extract_source_map("definitely not json", "https://example.test/app.js.map")
        self.assertFalse(parsed["valid"])

    def test_local_paths_are_never_resolved_to_files(self):
        import json as json_module
        payload = {"version": 3, "sources": ["/etc/passwd", "../../../../etc/shadow"], "mappings": "AAAA"}
        parsed = extractors.extract_source_map(json_module.dumps(payload), "https://example.test/app.js.map")
        self.assertEqual(parsed["external"], [])  # no file:// resolution, no HTTP


class RobotsTests(unittest.TestCase):
    def test_disallow_and_allow_matching(self):
        robots = """
        User-agent: *
        Disallow: /private
        Allow: /private/public
        Disallow: /private/*/secret
        Sitemap: https://example.test/sitemap.xml
        """
        rules = extractors.parse_robots(robots)
        self.assertTrue(rules.present)
        self.assertTrue(rules.allows("/public/page"))
        self.assertFalse(rules.allows("/private/area"))
        self.assertTrue(rules.allows("/private/public/page"))
        self.assertFalse(rules.allows("/private/x/secret/item"))
        self.assertEqual(rules.sitemaps, ["https://example.test/sitemap.xml"])

    def test_wildcard_and_anchor(self):
        robots = "User-agent: *\nDisallow: /*.pdf$\nAllow: /docs/*.pdf$"
        rules = extractors.parse_robots(robots)
        self.assertFalse(rules.allows("/files/report.pdf"))
        self.assertTrue(rules.allows("/docs/report.pdf"))
        self.assertTrue(rules.allows("/files/report.pdfx"))

    def test_other_agents_do_not_restrict_us(self):
        robots = "User-agent: Googlebot\nDisallow: /\n"
        rules = extractors.parse_robots(robots)
        self.assertTrue(rules.allows("/anything"))

    def test_empty_disallow_is_open(self):
        rules = extractors.parse_robots("User-agent: *\nDisallow:\n")
        self.assertTrue(rules.allows("/anything"))


class SitemapTests(unittest.TestCase):
    def test_urlset(self):
        xml = """
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>https://example.test/page1</loc></url>
          <url><loc>https://example.test/page2</loc></url>
        </urlset>
        """
        parsed = extractors.parse_sitemap(xml)
        self.assertEqual(parsed["kind"], "urlset")
        self.assertEqual(parsed["urls"], ["https://example.test/page1", "https://example.test/page2"])

    def test_sitemap_index(self):
        xml = """
        <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <sitemap><loc>https://example.test/sitemap-products.xml</loc></sitemap>
          <sitemap><loc>https://example.test/sitemap-blog.xml</loc></sitemap>
        </sitemapindex>
        """
        parsed = extractors.parse_sitemap(xml)
        self.assertEqual(parsed["kind"], "sitemapindex")
        self.assertEqual(parsed["sitemaps"], [
            "https://example.test/sitemap-products.xml",
            "https://example.test/sitemap-blog.xml",
        ])

    def test_broken_xml(self):
        parsed = extractors.parse_sitemap("<not-xml")
        self.assertEqual(parsed, {"kind": None, "urls": [], "sitemaps": []})


if __name__ == "__main__":
    unittest.main()
