package webassets

import "embed"

// SilkWasmSHA256 is the pinned SHA-256 digest of idranme/silk-wasm@3.7.1 lib/silk.wasm (MIT).
const SilkWasmSHA256 = "88152af59af535b8056ac806710824b2259a361027451b494f175f48fb39c807"

// HtmxMinJSSHA256 is the pinned SHA-256 digest of htmx.org@2.0.4 dist/htmx.min.js (0BSD).
const HtmxMinJSSHA256 = "e209dda5c8235479f3166defc7750e1dbcd5a5c1808b7792fc2e6733768fb447"

// StaticFS embeds all static web assets (CSS, htmx.min.js, derived brand icons, silk.wasm).
//
//go:embed static/*
var StaticFS embed.FS

// TemplateFS embeds all Go html/template files for the SSR Admin UI.
//
//go:embed templates/*.html
var TemplateFS embed.FS

// SilkWasm embeds the compiled SILK v3 WebAssembly codec module.
//
//go:embed static/silk.wasm
var SilkWasm []byte
