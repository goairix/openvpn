package access

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

const maxZTNARewriteBytes = 10 << 20 // 10 MiB safety cap for buffered HTML/CSS rewriting.

var (
	htmlRootAttrRe   = regexp.MustCompile(`(?i)\b(href|src|action|poster)\s*=\s*(["'])(/(?:[^/"'][^"']*)?)["']`)
	htmlSrcsetAttrRe = regexp.MustCompile(`(?i)\b(srcset|imagesrcset)\s*=\s*(["'])([^"']+)["']`)
	headOpenTagRe    = regexp.MustCompile(`(?i)<head\b[^>]*>`)
	cssRootURLRe     = regexp.MustCompile(`(?i)url\(\s*(["']?)(/[^)"']+)["']?\s*\)`)
	cookiePathRe     = regexp.MustCompile(`(?i)(;\s*path\s*=\s*)([^;]*)`)
	linkHeaderURIRe  = regexp.MustCompile(`<(/[^/>][^>]*)>`)
	refreshURLRe     = regexp.MustCompile(`(?i)(url\s*=\s*["']?)(/[^;"'\s]+)`)
)

// rewriteSubpathResponse adapts root-relative redirects, preload Link headers, cookies, HTML assets/scripts,
// and CSS url() references so legacy and modern SSR/SPA internal web apps (such as Proxmox VE and Next.js)
// work under /ztna/<app-id>/ without a dedicated subdomain.
func rewriteSubpathResponse(resp *http.Response, prefix string) error {
	if loc := resp.Header.Get("Location"); shouldPrefixSubpath(loc, prefix) {
		resp.Header.Set("Location", prefix+loc)
	}
	if cl := resp.Header.Get("Content-Location"); shouldPrefixSubpath(cl, prefix) {
		resp.Header.Set("Content-Location", prefix+cl)
	}
	rewriteLinkHeaders(resp.Header, prefix)
	rewriteRefreshHeaders(resp.Header, prefix)
	rewriteSetCookiePaths(resp.Header, prefix)

	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	isHTML := strings.HasPrefix(ct, "text/html") || strings.HasPrefix(ct, "application/xhtml+xml")
	isCSS := strings.HasPrefix(ct, "text/css")
	if !isHTML && !isCSS {
		return nil
	}
	if resp.ContentLength > maxZTNARewriteBytes {
		return nil
	}

	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if enc != "" && enc != "gzip" && enc != "identity" {
		return nil
	}

	raw, truncated, err := readBoundedBody(resp.Body, maxZTNARewriteBytes)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if truncated {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return nil
	}

	body := raw
	if enc == "gzip" {
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return nil
		}
		decoded, decTrunc, err := readBoundedBody(gr, maxZTNARewriteBytes)
		_ = gr.Close()
		if err != nil || decTrunc {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return nil
		}
		body = decoded
	}

	var rewritten []byte
	if isHTML {
		rewritten = rewriteHTMLSubpath(body, prefix)
		// Upstream CSP could block the injected subpath fetch/XHR/WebSocket shim.
		resp.Header.Del("Content-Security-Policy")
		resp.Header.Del("Content-Security-Policy-Report-Only")
	} else {
		rewritten = rewriteCSSSubpath(body, prefix)
	}

	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
	resp.ContentLength = int64(len(rewritten))
	resp.Body = io.NopCloser(bytes.NewReader(rewritten))
	return nil
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}

func shouldPrefixSubpath(raw, prefix string) bool {
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return false
	}
	return raw != prefix && !strings.HasPrefix(raw, prefix+"/")
}

func rewriteLinkHeaders(h http.Header, prefix string) {
	links := h.Values("Link")
	if len(links) == 0 {
		return
	}
	h.Del("Link")
	for _, raw := range links {
		updated := linkHeaderURIRe.ReplaceAllStringFunc(raw, func(match string) string {
			sub := linkHeaderURIRe.FindStringSubmatch(match)
			if len(sub) != 2 || !shouldPrefixSubpath(sub[1], prefix) {
				return match
			}
			return "<" + prefix + sub[1] + ">"
		})
		h.Add("Link", updated)
	}
}

func rewriteRefreshHeaders(h http.Header, prefix string) {
	vals := h.Values("Refresh")
	if len(vals) == 0 {
		return
	}
	h.Del("Refresh")
	for _, raw := range vals {
		updated := refreshURLRe.ReplaceAllStringFunc(raw, func(match string) string {
			sub := refreshURLRe.FindStringSubmatch(match)
			if len(sub) != 3 || !shouldPrefixSubpath(sub[2], prefix) {
				return match
			}
			return sub[1] + prefix + sub[2]
		})
		h.Add("Refresh", updated)
	}
}

func rewriteSetCookiePaths(h http.Header, prefix string) {
	cookies := h.Values("Set-Cookie")
	if len(cookies) == 0 {
		return
	}
	h.Del("Set-Cookie")
	for _, raw := range cookies {
		updated := cookiePathRe.ReplaceAllStringFunc(raw, func(match string) string {
			sub := cookiePathRe.FindStringSubmatch(match)
			if len(sub) != 3 {
				return match
			}
			p := strings.TrimSpace(sub[2])
			if p == "" || p == "/" {
				return sub[1] + prefix + "/"
			}
			if shouldPrefixSubpath(p, prefix) {
				return sub[1] + prefix + p
			}
			return match
		})
		h.Add("Set-Cookie", updated)
	}
}

func rewriteHTMLSubpath(body []byte, prefix string) []byte {
	out := htmlRootAttrRe.ReplaceAllFunc(body, func(match []byte) []byte {
		sub := htmlRootAttrRe.FindSubmatch(match)
		if len(sub) != 4 {
			return match
		}
		attr, quote, path := sub[1], sub[2], string(sub[3])
		if len(quote) != 1 || match[len(match)-1] != quote[0] || !shouldPrefixSubpath(path, prefix) {
			return match
		}
		var b bytes.Buffer
		b.Write(attr)
		b.WriteByte('=')
		b.Write(quote)
		b.WriteString(prefix)
		b.WriteString(path)
		b.Write(quote)
		return b.Bytes()
	})
	out = htmlSrcsetAttrRe.ReplaceAllFunc(out, func(match []byte) []byte {
		sub := htmlSrcsetAttrRe.FindSubmatch(match)
		if len(sub) != 4 {
			return match
		}
		attr, quote, val := sub[1], sub[2], string(sub[3])
		if len(quote) != 1 || match[len(match)-1] != quote[0] {
			return match
		}
		parts := strings.Split(val, ",")
		changed := false
		for i, part := range parts {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) > 0 && shouldPrefixSubpath(fields[0], prefix) {
				fields[0] = prefix + fields[0]
				parts[i] = strings.Join(fields, " ")
				changed = true
			}
		}
		if !changed {
			return match
		}
		var b bytes.Buffer
		b.Write(attr)
		b.WriteByte('=')
		b.Write(quote)
		b.WriteString(strings.Join(parts, ", "))
		b.Write(quote)
		return b.Bytes()
	})

	shim := buildZTNASubpathShim(prefix)
	if loc := headOpenTagRe.FindIndex(out); loc != nil {
		var b bytes.Buffer
		b.Grow(len(out) + len(shim))
		b.Write(out[:loc[1]])
		b.Write(shim)
		b.Write(out[loc[1]:])
		return b.Bytes()
	}
	return append(shim, out...)
}

func rewriteCSSSubpath(body []byte, prefix string) []byte {
	return cssRootURLRe.ReplaceAllFunc(body, func(match []byte) []byte {
		sub := cssRootURLRe.FindSubmatch(match)
		if len(sub) != 3 {
			return match
		}
		quote, path := sub[1], string(sub[2])
		if !shouldPrefixSubpath(path, prefix) {
			return match
		}
		var b bytes.Buffer
		b.WriteString("url(")
		b.Write(quote)
		b.WriteString(prefix)
		b.WriteString(path)
		b.Write(quote)
		b.WriteByte(')')
		return b.Bytes()
	})
}

func buildZTNASubpathShim(prefix string) []byte {
	quotedPrefix, _ := json.Marshal(prefix)
	var b strings.Builder
	b.WriteString(`<script data-ztna-shim="1">(function(){var P=`)
	b.Write(quotedPrefix)
	b.WriteString(`;window.TURBOPACK_CHUNK_BASE_PATH=P+"/_next/";function rw(u){if(typeof u!=="string"||!u)return u;if(u.indexOf(P+"/")===0||u===P)return u;if(u.charAt(0)==="/"&&u.charAt(1)!=="/")return P+u;try{var p=new URL(u,window.location.href);if(p.host===window.location.host&&(p.protocol==="http:"||p.protocol==="https:"||p.protocol==="ws:"||p.protocol==="wss:")&&p.pathname.indexOf(P+"/")!==0&&p.pathname!==P){p.pathname=P+p.pathname;return p.toString();}}catch(e){}return u;}`)
	b.WriteString(`var xo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){var a=Array.prototype.slice.call(arguments);if(typeof a[1]==="string")a[1]=rw(a[1]);return xo.apply(this,a);};`)
	b.WriteString(`if(window.fetch){var wf=window.fetch;window.fetch=function(i,n){if(typeof i==="string"){i=rw(i);}else if(i&&typeof i==="object"&&typeof i.url==="string"){var nu=rw(i.url);if(nu!==i.url)i=new Request(nu,i);}return wf.call(this,i,n);};}`)
	b.WriteString(`if(window.WebSocket){var WS=window.WebSocket;var W=function(u,p){var nu=typeof u==="string"?rw(u):u;return p!==undefined?new WS(nu,p):new WS(nu);};W.prototype=WS.prototype;W.CONNECTING=WS.CONNECTING;W.OPEN=WS.OPEN;W.CLOSING=WS.CLOSING;W.CLOSED=WS.CLOSED;window.WebSocket=W;}`)
	b.WriteString(`if(window.EventSource){var ES=window.EventSource;var E=function(u,o){var nu=typeof u==="string"?rw(u):u;return o!==undefined?new ES(nu,o):new ES(nu);};E.prototype=ES.prototype;E.CONNECTING=ES.CONNECTING;E.OPEN=ES.OPEN;E.CLOSED=ES.CLOSED;window.EventSource=E;}`)
	b.WriteString(`if(navigator&&typeof navigator.sendBeacon==="function"){var sb=navigator.sendBeacon.bind(navigator);navigator.sendBeacon=function(u,d){return sb(typeof u==="string"?rw(u):u,d);};}`)
	b.WriteString(`if(window.history){["pushState","replaceState"].forEach(function(fn){var orig=window.history[fn];if(typeof orig==="function"){window.history[fn]=function(s,t,u){if(typeof u==="string")u=rw(u);return orig.call(this,s,t,u);};}});}`)
	b.WriteString(`var wo=window.open;window.open=function(u){var a=Array.prototype.slice.call(arguments);if(typeof a[0]==="string")a[0]=rw(a[0]);return wo.apply(this,a);};`)
	b.WriteString(`var sa=Element.prototype.setAttribute;Element.prototype.setAttribute=function(k,v){if(typeof k==="string"&&typeof v==="string"){var lk=k.toLowerCase();if(lk==="src"||lk==="href"||lk==="action")v=rw(v);}return sa.call(this,k,v);};`)
	b.WriteString(`[["HTMLImageElement","src"],["HTMLScriptElement","src"],["HTMLLinkElement","href"],["HTMLIFrameElement","src"],["HTMLFormElement","action"]].forEach(function(pair){var C=window[pair[0]];if(!C||!C.prototype)return;var d=Object.getOwnPropertyDescriptor(C.prototype,pair[1]);if(!d||!d.set||!d.get)return;Object.defineProperty(C.prototype,pair[1],{configurable:true,enumerable:d.enumerable,get:function(){return d.get.call(this);},set:function(v){return d.set.call(this,typeof v==="string"?rw(v):v);}});});`)
	b.WriteString(`})();</script>`)
	return []byte(b.String())
}
