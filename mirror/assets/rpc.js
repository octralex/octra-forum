(function (global) {
  const ADDR_RE = /^oct[1-9A-HJ-NP-Za-km-z]{30,64}$/;
  const SAFE_MEDIA_RE = /^\/media\/[A-Za-z0-9._-]{1,80}$/;
  const MEDIA_MIME = {
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp"
  };
  const MAX_CACHE = 512;
  const MAX_MEDIA_BYTES = 2 * 1024 * 1024;

  function isValidAddress(addr) {
    return typeof addr === "string" && ADDR_RE.test(addr);
  }

  function isSafeMediaPath(path) {
    if (typeof path !== "string" || path.includes("..")) return false;
    if (!SAFE_MEDIA_RE.test(path)) return false;
    const dot = path.lastIndexOf(".");
    if (dot < 0) return false;
    return Boolean(MEDIA_MIME[path.slice(dot).toLowerCase()]);
  }

  function mediaMime(path) {
    const dot = path.lastIndexOf(".");
    return dot >= 0 ? (MEDIA_MIME[path.slice(dot).toLowerCase()] || "") : "";
  }

  function parseIntSafe(v, fallback) {
    const n = Number.parseInt(String(v || ""), 10);
    return Number.isFinite(n) ? n : (fallback || 0);
  }

  function parseMeta(raw) {
    const p = String(raw || "").split("|");
    return {
      spec: p[0] || "forum/1.0",
      privacy: parseIntSafe(p[1], 0),
      entries: parseIntSafe(p[2], 0),
      estWork: parseIntSafe(p[3], 0),
      cap: Math.max(1, parseIntSafe(p[4], 20000000)),
      cats: parseIntSafe(p[5], 0),
      threads: parseIntSafe(p[6], 0),
      posts: parseIntSafe(p[7], 0),
      flags: parseIntSafe(p[8], 0),
      modLogs: parseIntSafe(p[9], 0),
      archived: parseIntSafe(p[10], 0)
    };
  }

  function parseShard(raw) {
    if (!raw) {
      return {
        index: 1,
        prevCircle: "",
        prevProgram: "",
        nextCircle: "",
        nextProgram: "",
        archived: 0,
        rolloverPct: 75,
        spawner: ""
      };
    }
    const p = String(raw).split("|");
    return {
      index: Math.max(1, parseIntSafe(p[0], 1)),
      prevCircle: p[1] || "",
      prevProgram: p[2] || "",
      nextCircle: p[3] || "",
      nextProgram: p[4] || "",
      archived: parseIntSafe(p[5], 0),
      rolloverPct: parseIntSafe(p[6], 75),
      spawner: p[7] || ""
    };
  }

  class ForumRpcClient {
    constructor(rpcUrls, ttlMs) {
      const list = Array.isArray(rpcUrls) ? rpcUrls : [rpcUrls];
      this.rpcUrls = list.map((u) => String(u || "").trim()).filter(Boolean);
      this.activeIdx = 0;
      this.ttlMs = Number(ttlMs) > 0 ? Number(ttlMs) : 15000;
      this.cache = new Map();
      this.inflight = new Map();
    }

    get rpcUrl() {
      return this.rpcUrls[this.activeIdx] || this.rpcUrls[0] || "";
    }

    _getCached(key) {
      const hit = this.cache.get(key);
      if (!hit) return undefined;
      if (Date.now() > hit.exp) {
        this.cache.delete(key);
        return undefined;
      }
      this.cache.delete(key);
      this.cache.set(key, hit);
      return hit.val;
    }

    _setCached(key, val, ttlMs) {
      if (this.cache.size >= MAX_CACHE) {
        const oldest = this.cache.keys().next().value;
        if (oldest !== undefined) this.cache.delete(oldest);
      }
      this.cache.set(key, { val, exp: Date.now() + (ttlMs || this.ttlMs) });
    }

    async call(method, params) {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
      let lastErr = null;
      const totalAttempts = Math.max(3, this.rpcUrls.length * 2);
      for (let attempt = 0; attempt < totalAttempts; attempt++) {
        const idx = (this.activeIdx + attempt) % this.rpcUrls.length;
        const url = this.rpcUrls[idx];
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 12000);
        try {
          const resp = await fetch(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body,
            signal: ctrl.signal,
            credentials: "omit",
            referrerPolicy: "no-referrer"
          });
          clearTimeout(timer);
          if (!resp.ok) throw new Error("RPC HTTP " + resp.status);
          const data = await resp.json();
          if (data && data.error) {
            const code = data.error.code;
            if ((code === -32012 || code === -32005) && attempt + 1 < totalAttempts) {
              await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
              continue;
            }
            throw new Error(data.error.message || "RPC error");
          }
          this.activeIdx = idx;
          return data ? data.result : null;
        } catch (err) {
          clearTimeout(timer);
          lastErr = err;
          if (attempt + 1 < totalAttempts) {
            await new Promise((r) => setTimeout(r, 300 * Math.min(3, attempt + 1)));
          }
        }
      }
      throw lastErr || new Error("RPC unavailable");
    }

    async cached(key, ttlMs, fn) {
      const hit = this._getCached(key);
      if (hit !== undefined) return hit;
      if (this.inflight.has(key)) return this.inflight.get(key);
      const p = fn().then(
        (val) => {
          this.inflight.delete(key);
          this._setCached(key, val, ttlMs);
          return val;
        },
        (err) => {
          this.inflight.delete(key);
          throw err;
        }
      );
      this.inflight.set(key, p);
      return p;
    }

    async view(program, fn, params, ttlMs) {
      const key = "v:" + program + ":" + fn + ":" + JSON.stringify(params || []);
      return this.cached(key, ttlMs || this.ttlMs, async () => {
        const res = await this.call("contract_call", [program, fn, params || []]);
        if (res && typeof res === "object" && "result" in res) {
          return res.result == null ? "" : String(res.result);
        }
        return res == null ? "" : String(res);
      });
    }

    async publicKey(addr) {
      if (!isValidAddress(addr)) return "";
      return this.cached("pk:" + addr, 60000, async () => {
        try {
          const res = await this.call("octra_publicKey", [addr]);
          return (res && res.public_key) ? String(res.public_key) : "";
        } catch (_) {
          return "";
        }
      });
    }

    async circleJson(circleId, path) {
      if (!circleId || typeof path !== "string" || !/^\/[A-Za-z0-9._-]{1,64}\.json$/.test(path)) return null;
      return this.cached("cj:" + circleId + ":" + path, 60000, async () => {
        try {
          const res = await this.call("circle_asset", [circleId, path]);
          if (!res || typeof res !== "object") return null;
          const b64 = res.data_b64 || res.content_b64 || res.body_b64 || res.data || "";
          if (!b64 || typeof b64 !== "string" || b64.length > 32768) return null;
          const bin = atob(b64);
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          const parsed = JSON.parse(new TextDecoder().decode(bytes));
          return (parsed && typeof parsed === "object") ? parsed : null;
        } catch (_) {
          return null;
        }
      });
    }

    async mediaBytes(circleId, path) {
      if (!circleId || !isSafeMediaPath(path)) return null;
      const mime = mediaMime(path);
      if (!mime) return null;
      return this.cached("m:" + circleId + ":" + path, 60000, async () => {
        try {
          const res = await this.call("circle_asset", [circleId, path]);
          if (!res || typeof res !== "object") return null;
          const b64 = res.data_b64 || res.content_b64 || res.body_b64 || res.data || "";
          if (!b64 || typeof b64 !== "string") return null;
          if (Math.ceil((b64.length * 3) / 4) > MAX_MEDIA_BYTES) return null;
          const bin = atob(b64);
          if (bin.length > MAX_MEDIA_BYTES) return null;
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          return { bytes, mime };
        } catch (_) {
          return null;
        }
      });
    }

    async discoverShards(rootProgram, rootCircle, maxHops) {
      const limit = Math.max(1, Math.min(64, Number(maxHops) || 32));
      const shards = [];
      const seen = new Set();
      let curProg = rootProgram;
      let curCircle = rootCircle || "";

      for (let hop = 0; hop < limit && curProg && !seen.has(curProg); hop++) {
        seen.add(curProg);
        const [metaRaw, shardRaw] = await Promise.all([
          this.view(curProg, "get_meta", []),
          this.view(curProg, "get_shard", []).catch(() => "")
        ]);
        const meta = parseMeta(metaRaw);
        const shard = parseShard(shardRaw);
        shards.push({
          index: shard.index || (hop + 1),
          program: curProg,
          circle: curCircle,
          meta,
          shard
        });
        if (shard.nextProgram && isValidAddress(shard.nextProgram) && !seen.has(shard.nextProgram)) {
          curProg = shard.nextProgram;
          curCircle = shard.nextCircle || "";
        } else {
          break;
        }
      }
      return shards;
    }
  }

  global.ForumRpc = {
    ForumRpcClient,
    isValidAddress,
    isSafeMediaPath,
    parseIntSafe,
    parseMeta,
    parseShard
  };
})(window);
