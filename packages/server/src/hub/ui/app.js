// agent-trap hub console. Read-only. Every value shown here is attacker-controlled
// (user agents, paths, IPs, captured fields) or sensor-controlled, so the DOM is built
// exclusively with textContent / setAttribute. No HTML-parsing DOM APIs anywhere, and
// class names and CSS values never come from data.
(function () {
  'use strict';

  // --- helpers ----------------------------------------------------------------------------

  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      for (var k in attrs) {
        if (!Object.prototype.hasOwnProperty.call(attrs, k) || attrs[k] == null) continue;
        if (k === 'text') el.textContent = String(attrs[k]);
        else if (k === 'onclick') el.addEventListener('click', attrs[k]);
        else el.setAttribute(k, String(attrs[k]));
      }
    }
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  // Flattens nested arrays to any depth.
  function add(el, c) {
    if (c == null || c === false) return;
    if (Array.isArray(c))
      c.forEach(function (x) {
        add(el, x);
      });
    else
      el.appendChild(
        typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c,
      );
  }

  // Replace an element's children; arrays are flattened like h() does.
  function fill(el) {
    el.replaceChildren();
    for (var i = 1; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }

  function api(path) {
    return fetch(path, {
      credentials: 'same-origin',
      headers: { accept: 'application/json' },
    }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  }

  var SVG = 'http://www.w3.org/2000/svg';
  function svg(tag, attrs) {
    var el = document.createElementNS(SVG, tag);
    for (var k in attrs)
      if (Object.prototype.hasOwnProperty.call(attrs, k)) el.setAttribute(k, String(attrs[k]));
    for (var i = 2; i < arguments.length; i++) if (arguments[i]) el.appendChild(arguments[i]);
    return el;
  }
  function icon(paths, size) {
    var s = svg('svg', {
      width: size || 18,
      height: size || 18,
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': 1.7,
      'aria-hidden': 'true',
    });
    paths.forEach(function (d) {
      s.appendChild(svg('path', { d: d }));
    });
    return s;
  }
  var ARROW = ['M5 12h14', 'M13 6l6 6-6 6'];
  var OUT = ['M7 17 17 7', 'M8 7h9v9'];

  function str(v) {
    return v == null ? '' : String(v);
  }
  function num(v) {
    var n = Number(v);
    return isFinite(n) ? n : 0;
  }
  function ago(ts) {
    if (!ts) return 'never';
    return age(Date.now() - ts) + ' ago';
  }
  function age(ms) {
    var s = Math.max(0, Math.round(ms / 1000));
    if (s < 60) return s + 's';
    if (s < 3600) return Math.round(s / 60) + 'm';
    if (s < 86400) return Math.round(s / 3600) + 'h';
    return Math.round(s / 86400) + 'd';
  }
  // "2 S", "14 MIN", "3 H", "2 D" (instrument style).
  function ageCaps(ms) {
    var s = Math.max(0, Math.round(ms / 1000));
    if (s < 60) return s + ' S';
    if (s < 3600) return Math.round(s / 60) + ' MIN';
    if (s < 172800) return Math.round(s / 3600) + ' H';
    return Math.round(s / 86400) + ' D';
  }
  function span(ms) {
    var m = Math.max(1, Math.round(ms / 60000));
    if (m < 60) return m + ' min';
    var hr = Math.floor(m / 60);
    if (hr < 48) return hr + ' h' + (m % 60 ? ' ' + (m % 60) + ' min' : '');
    return Math.round(hr / 24) + ' days';
  }
  function time(ts) {
    return ts ? new Date(num(ts)).toISOString().replace('T', ' ').slice(0, 19) : '';
  }
  function clock(ts) {
    return new Date(num(ts)).toISOString().slice(11, 19);
  }
  function hm(ts) {
    return new Date(num(ts)).toISOString().slice(11, 16);
  }
  var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  function shortDay(iso) {
    var m = /^(\d{4})-(\d{2})-(\d{2})/.exec(str(iso));
    return m ? MONTHS[Number(m[2]) - 1] + ' ' + Number(m[3]) : str(iso);
  }
  // The trap stores the raw query string, with or without its "?".
  function qs(q) {
    q = str(q);
    return q ? (q.charAt(0) === '?' ? q : '?' + q) : '';
  }
  function compact(n) {
    n = num(n);
    if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e3) return (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + 'k';
    return String(n);
  }
  function plural(n, one, many) {
    return n.toLocaleString() + ' ' + (n === 1 ? one : many);
  }
  var WORDS = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine'];
  function words(n) {
    return WORDS[n] || String(n);
  }
  function listing(xs) {
    if (xs.length <= 1) return xs.join('');
    return xs.slice(0, -1).join(', ') + ' and ' + xs[xs.length - 1];
  }
  function gbNum(bytes) {
    bytes = num(bytes);
    return (bytes / 1e9).toFixed(bytes >= 1e10 ? 0 : 1);
  }
  // CSP forbids inline style attributes; the CSSOM property is allowed.
  function sized(el, prop, pct) {
    el.style[prop] = Math.max(0, Math.min(100, num(pct))) + '%';
    return el;
  }
  var ACRONYMS = {
    mcp: 'MCP',
    graphql: 'GraphQL',
    api: 'API',
    jwt: 'JWT',
    llm: 'LLM',
    ai: 'AI',
    oauth: 'OAuth',
    sse: 'SSE',
    sso: 'SSO',
    mfa: 'MFA',
    aws: 'AWS',
    ssh: 'SSH',
    sql: 'SQL',
    json: 'JSON',
    url: 'URL',
    ip: 'IP',
    id: 'ID',
    php: 'PHP',
    wp: 'WP',
    rdweb: 'RDWeb',
    owa: 'OWA',
    vpn: 'VPN',
    a2a: 'A2A',
  };
  function pretty(node) {
    var s = str(node).replace(/[-_]+/g, ' ').trim();
    if (s === 'miss') return 'Not found';
    if (!s) return '—';
    s = s.replace(/[A-Za-z0-9]+/g, function (w) {
      return Object.prototype.hasOwnProperty.call(ACRONYMS, w.toLowerCase())
        ? ACRONYMS[w.toLowerCase()]
        : w;
    });
    return s.charAt(0).toUpperCase() + s.slice(1);
  }
  function pref(key, value) {
    try {
      if (value === undefined) return window.localStorage.getItem(key);
      window.localStorage.setItem(key, value);
    } catch {
      /* storage unavailable */
    }
    return null;
  }
  function download(name, type, text) {
    var a = h('a', { download: name, href: URL.createObjectURL(new Blob([text], { type: type })) });
    document.body.appendChild(a);
    a.click();
    a.remove();
  }
  function copy(text, button) {
    var done = function (ok) {
      var label = button.getAttribute('data-label') || button.textContent;
      button.setAttribute('data-label', label);
      var span = button.querySelector('.label');
      if (span) span.textContent = ok ? 'Copied' : 'Copy failed';
      setTimeout(function () {
        if (span) span.textContent = label;
      }, 1600);
    };
    if (navigator.clipboard && navigator.clipboard.writeText)
      navigator.clipboard.writeText(text).then(
        function () {
          done(true);
        },
        function () {
          done(false);
        },
      );
    else done(false);
  }

  var CAT = {
    'ai-agent': 'AI agent',
    scanner: 'Scanner',
    human: 'Human',
    crawler: 'Crawler',
    unclassified: 'Unclassified',
  };
  var SHORT = {
    'ai-agent': 'Agent',
    scanner: 'Scanner',
    human: 'Human',
    crawler: 'Crawler',
    unclassified: 'Unknown',
  };
  var ORDER = ['ai-agent', 'scanner', 'human', 'crawler', 'unclassified'];
  function catClass(c) {
    return ORDER.indexOf(c) >= 0 ? c : 'unclassified';
  }
  function catBadge(cat, conf, tool) {
    var c = catClass(cat);
    return h(
      'span',
      { class: 'catwrap' },
      h('span', { class: 'cat ' + c, text: CAT[c] }),
      tool ? h('span', { class: 'tool', text: str(tool) }) : null,
      conf && c !== 'unclassified' && /^(high|medium|low)$/.test(conf)
        ? h('span', { class: 'conf ' + conf, text: conf })
        : null,
    );
  }
  // --- threat intel (what other feeds know about an address) -----------------------------

  var INTEL_ORDER = ['abuseipdb', 'isc', 'internetdb', 'lists'];
  var INTEL_NAME = {
    abuseipdb: 'AbuseIPDB',
    isc: 'DShield',
    internetdb: 'Shodan',
    spamhaus: 'Spamhaus DROP',
    cins: 'CINS Army',
    blocklistde: 'blocklist.de',
    etcompromised: 'ET compromised',
    lists: 'Blocklists',
  };
  // Downloaded whole and checked in the hub; shown together on one line.
  var INTEL_LISTS = ['spamhaus', 'cins', 'blocklistde', 'etcompromised'];
  var INTEL_LINK = {
    abuseipdb: 'https://www.abuseipdb.com/check/',
    isc: 'https://isc.sans.edu/ipinfo/',
    internetdb: 'https://www.shodan.io/host/',
  };

  /** One line per source: [text, bad?] where bad marks a known-hostile answer. */
  function intelLine(r) {
    var d = r.data || {};
    if (d.pending) return ['pending', false, 'pending'];
    if (r.source === 'lists') {
      var on = r.lists.filter(function (x) {
        return (x.data || {}).listed;
      });
      if (!on.length) return ['on none of ' + words(r.lists.length) + ' lists', false];
      return [
        on
          .map(function (x) {
            var id = str((x.data || {}).sblid);
            return (INTEL_NAME[x.source] || x.source) + (id ? ' (' + id + ')' : '');
          })
          .join(' · '),
        true,
      ];
    }
    if (r.source === 'abuseipdb') {
      if (!num(d.reports)) return ['never reported', false];
      return [
        num(d.score) +
          '% abuse · ' +
          plural(num(d.reports), 'report', 'reports') +
          ' by ' +
          plural(num(d.reporters), 'user', 'users') +
          (d.isp ? ' · ' + str(d.isp) : '') +
          (d.usage ? ' (' + str(d.usage) + ')' : '') +
          (d.tor ? ' · Tor' : ''),
        num(d.score) >= 50,
      ];
    }
    if (r.source === 'isc') {
      var parts = [];
      if (num(d.webHoneypots))
        parts.push(
          'seen by ' +
            plural(num(d.webHoneypots), 'other web honeypot', 'other web honeypots') +
            (d.webFirstSeen ? ' (' + str(d.webFirstSeen) + ' → ' + str(d.webLastSeen) + ')' : ''),
        );
      if (num(d.attacks) || num(d.reports))
        parts.push(plural(num(d.attacks) || num(d.reports), 'attack', 'attacks') + ' on sensors');
      if (d.cloud) parts.push(str(d.cloud));
      else if (d.asName) parts.push(str(d.asName));
      return [
        parts.length ? parts.join(' · ') : 'not seen',
        !!(num(d.webHoneypots) || num(d.attacks)),
      ];
    }
    if (r.source === 'internetdb') {
      if (!d.known) return ['nothing known', false];
      var bits = [];
      if (Array.isArray(d.ports) && d.ports.length)
        bits.push('ports ' + d.ports.slice(0, 8).join(', '));
      if (Array.isArray(d.tags) && d.tags.length) bits.push(d.tags.join(', '));
      if (Array.isArray(d.vulns) && d.vulns.length)
        bits.push(plural(d.vulns.length, 'known CVE', 'known CVEs'));
      return [
        bits.join(' · ') || 'no open ports seen',
        Array.isArray(d.tags) &&
          d.tags.some(function (t) {
            return /scanner|compromised|malware|c2|botnet/.test(str(t));
          }),
      ];
    }
    return [JSON.stringify(d).slice(0, 80), false];
  }

  /**
   * What other feeds know about `ip`. "Unknown to every feed" is worth saying: a capable
   * attacker from a clean address is what a trap catches that blocklists do not.
   */
  function reputation(ip, results, title) {
    var all = Array.isArray(results) ? results : [];
    var lists = all.filter(function (r) {
      return INTEL_LISTS.indexOf(r.source) >= 0;
    });
    var list = all
      .filter(function (r) {
        return INTEL_LISTS.indexOf(r.source) < 0;
      })
      .concat(lists.length ? [{ source: 'lists', lists: lists, data: {} }] : [])
      .sort(function (a, b) {
        return INTEL_ORDER.indexOf(a.source) - INTEL_ORDER.indexOf(b.source);
      });
    var lines = list.map(function (r) {
      return { r: r, l: intelLine(r) };
    });
    var clean =
      lines.length >= 2 &&
      lines.every(function (x) {
        return !x.l[1] && !x.l[2] && !(x.r.source === 'abuseipdb' && num((x.r.data || {}).reports));
      });
    return h(
      'section',
      { class: 'intel' },
      h(
        'div',
        { class: 'stat-head' },
        h('h2', { text: title || 'Reputation' }),
        title ? null : h('span', { class: 'muted small mono', text: str(ip) }),
      ),
      clean
        ? h('p', {
            class: 'intel-clean',
            title: 'No feed has this address as hostile: blocklists would let it through.',
            text: 'Unknown to every feed',
          })
        : null,
      lines.length
        ? h(
            'dl',
            { class: 'spec intel-list' },
            lines.map(function (x) {
              var link = INTEL_LINK[x.r.source];
              return [
                h(
                  'dt',
                  null,
                  link
                    ? h('a', {
                        href: link + encodeURIComponent(str(ip)),
                        target: '_blank',
                        rel: 'noopener noreferrer',
                        text: INTEL_NAME[x.r.source] || x.r.source,
                      })
                    : INTEL_NAME[x.r.source] || x.r.source,
                ),
                h('dd', {
                  class: x.l[1] ? 'bad' : x.l[2] ? 'muted' : null,
                  title:
                    x.r.source === 'lists'
                      ? x.r.lists
                          .map(function (y) {
                            return (
                              (INTEL_NAME[y.source] || y.source) +
                              ': ' +
                              ((y.data || {}).listed ? 'listed' : 'not listed')
                            );
                          })
                          .join('\n')
                      : x.l[2]
                        ? 'Looked up shortly: opening this page moved it to the front.'
                        : null,
                  text: x.l[0],
                }),
              ];
            }),
          )
        : h('p', {
            class: 'muted small',
            text: 'Not looked up yet. Scanners and AI agents are looked up within minutes; answers are kept for a week.',
          }),
    );
  }

  /** Marks a session or actor from one of your own addresses (hub ignore list). */
  function yoursMark(y) {
    if (!y) return null;
    var note = y && typeof y === 'object' ? str(y.note) : '';
    return h('span', {
      class: 'yours-mark',
      title:
        'From one of your own addresses' +
        (y && y.cidr ? ' (' + str(y.cidr) + ')' : '') +
        ': left out of alerts, never looked up or reported. Change with agent-trap hub ignore.',
      text: 'yours' + (note ? ' · ' + note : ''),
    });
  }

  /** Marks a session or actor that described itself (task, instructions…). */
  function saidMark(n) {
    return num(n) > 0
      ? h('span', {
          class: 'said-mark',
          title: 'It described its own task or instructions: see "In its own words"',
          text: 'in its own words',
        })
      : null;
  }
  function badge(label, score) {
    var l = /^(likely-llm-agent|suspicious-automation|low)$/.test(label) ? label : 'low';
    return h('span', { class: 'badge ' + l, text: score != null ? str(score) : l });
  }

  function table(cols, rows, empty, cls, sort) {
    var tbody = h('tbody');
    if (!rows.length)
      tbody.appendChild(
        h('tr', null, h('td', { colspan: cols.length, class: 'empty', text: empty })),
      );
    rows.forEach(function (r) {
      tbody.appendChild(r);
    });
    return h(
      'div',
      { class: 'table-box' },
      h(
        'table',
        { class: 'sessions' + (cls ? ' ' + cls : '') },
        h(
          'thead',
          null,
          h(
            'tr',
            null,
            cols.map(function (c) {
              if (!sort || !c[2]) return h('th', { scope: 'col', class: c[1] || null, text: c[0] });
              var on = sort.key === c[2];
              return h(
                'th',
                {
                  scope: 'col',
                  class: c[1] || null,
                  'aria-sort': on ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none',
                },
                h(
                  'button',
                  {
                    type: 'button',
                    class: 'sort' + (on ? ' on' : ''),
                    title: 'Sort by ' + c[0].toLowerCase(),
                    onclick: function () {
                      sort.onSort(c[2]);
                    },
                  },
                  c[0],
                  h('span', {
                    class: 'arrow',
                    'aria-hidden': 'true',
                    text: on ? (sort.dir === 'asc' ? '↑' : '↓') : '↕',
                  }),
                ),
              );
            }),
          ),
        ),
        tbody,
      ),
    );
  }
  /**
   * A table sorted in the browser. cols: [label, class, key, value(row), first direction];
   * `st` ({key, dir}) is kept by the caller, so the order survives leaving the page.
   */
  function sortable(cols, items, row, empty, st) {
    var box = h('div');
    function draw(refocus) {
      var col = cols.filter(function (c) {
        return c[2] === st.key;
      })[0];
      var sign = st.dir === 'asc' ? 1 : -1;
      var sorted = items
        .map(function (x, i) {
          return { x: x, i: i, v: col[3](x) };
        })
        .sort(function (a, b) {
          var d = typeof a.v === 'number' ? a.v - num(b.v) : str(a.v).localeCompare(str(b.v));
          return d * sign || a.i - b.i;
        });
      fill(
        box,
        table(
          cols,
          sorted.map(function (o) {
            return row(o.x);
          }),
          empty,
          null,
          {
            key: st.key,
            dir: st.dir,
            onSort: function (key) {
              if (key === st.key) st.dir = st.dir === 'asc' ? 'desc' : 'asc';
              else {
                st.key = key;
                st.dir = cols.filter(function (c) {
                  return c[2] === key;
                })[0][4];
              }
              draw(true);
            },
          },
        ),
      );
      // The clicked header was redrawn: keep keyboard users on it.
      var on = refocus && box.querySelector('button.sort.on');
      if (on) on.focus();
    }
    draw(false);
    return box;
  }

  function linkRow(href, cells) {
    var tr = h(
      'tr',
      {
        class: 'row',
        tabindex: 0,
        onclick: function (e) {
          if (e.target && e.target.closest && e.target.closest('a')) return;
          location.hash = href;
        },
      },
      cells,
    );
    tr.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') tr.click();
    });
    return tr;
  }
  function sessionHref(sensor, id) {
    return '#/s/' + encodeURIComponent(sensor) + '/' + encodeURIComponent(id);
  }
  function actorHref(id) {
    return '#/actors/' + encodeURIComponent(id);
  }
  function operatorHref(id) {
    return '#/operators/' + encodeURIComponent(id);
  }
  function sensorHref(name) {
    return '#/sensor/' + encodeURIComponent(name);
  }
  function hbar(pct, cls) {
    return h(
      'span',
      { class: 'hbar' },
      h('span', { class: 'hbar-axis' }),
      sized(h('span', { class: 'hbar-fill' + (cls ? ' ' + cls : '') }), 'width', pct),
    );
  }
  function pageHead(title, sub, controls) {
    return h(
      'div',
      { class: 'page-head' },
      h('div', null, h('h1', { text: title }), sub ? h('p', { class: 'sub' }, sub) : null),
      controls ? h('div', { class: 'controls' }, controls) : null,
    );
  }
  /** The trap's public address(es) as links: where attackers reach it. */
  function publicLinks(s) {
    var urls = (s && Array.isArray(s.publicUrls) ? s.publicUrls : []).filter(function (u) {
      return /^https?:\/\//.test(str(u));
    });
    var out = [];
    urls.forEach(function (u, i) {
      if (i) out.push(' · ');
      out.push(
        h('a', { href: str(u), target: '_blank', rel: 'noopener noreferrer', text: str(u) }),
      );
    });
    return out;
  }
  function publicHost(s) {
    var u = s && Array.isArray(s.publicUrls) ? str(s.publicUrls[0]) : '';
    return u.replace(/^https?:\/\//, '');
  }
  function sectionLabel(text) {
    return h('div', { class: 'sec-label', text: text });
  }

  // --- shell --------------------------------------------------------------------------------

  var main = document.getElementById('main');
  var statsEl = document.getElementById('stats');
  var syncEl = document.getElementById('sync');
  var hubInfo = document.getElementById('hub-info');
  var banner = document.getElementById('banner');
  var themeEl = document.getElementById('theme');
  var state = { fleet: null, timer: null, gen: 0 };

  function setMain() {
    fill(main, Array.prototype.slice.call(arguments));
  }
  function fail(e) {
    var msg = e && e.message ? e.message : String(e);
    setMain(
      h(
        'div',
        { class: 'page-main' },
        msg === 'HTTP 404'
          ? pageHead(
              'Not found',
              'Nothing here: it may have been pruned, or the link is from another hub.',
              h('a', { href: '#/', text: '← Fleet' }),
            )
          : h('p', { class: 'error', text: 'Could not load: ' + msg }),
      ),
    );
  }

  // Light is the default whatever the OS prefers; dark is an option.
  function theme(t) {
    t = t === 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', t);
    pref('hub.theme', t);
    fill(
      themeEl,
      ['light', 'dark'].map(function (x) {
        return h('button', {
          type: 'button',
          class: 'theme-btn' + (x === t ? ' on' : ''),
          'aria-pressed': x === t ? 'true' : 'false',
          text: x === 'light' ? 'Light' : 'Dark',
          onclick: function () {
            theme(x);
          },
        });
      }),
    );
  }
  theme(pref('hub.theme'));

  function dismissed() {
    try {
      var v = JSON.parse(pref('hub.dismissed') || '[]');
      return Array.isArray(v) ? v : [];
    } catch {
      return [];
    }
  }
  function renderBanner(b) {
    if (!b || dismissed().indexOf(b.seq) >= 0) {
      banner.hidden = true;
      fill(banner);
      return;
    }
    fill(
      banner,
      h('b', { text: 'Canary reused across sensors' }),
      h('span', {
        text:
          'A ' +
          str(b.kind || 'credential').replace(/_/g, ' ') +
          ' issued on ' +
          str(b.issuedOn) +
          ' was used on ' +
          str(b.seenOn) +
          ' ' +
          ago(b.ts),
      }),
      b.actor ? h('a', { href: actorHref(b.actor), text: 'Open actor ' + str(b.actor) }) : null,
      h('button', {
        type: 'button',
        class: 'dismiss',
        'aria-label': 'Dismiss',
        text: '×',
        onclick: function () {
          pref('hub.dismissed', JSON.stringify(dismissed().concat([b.seq]).slice(-50)));
          renderBanner(b);
        },
      }),
    );
    banner.hidden = false;
  }

  // --- sync monitor (sidebar, every page) ----------------------------------------------------

  function syncBar(pct, cls) {
    var bar = h('span', { class: 'sbar' + (cls ? ' ' + cls : '') });
    var fillEl = h('span', { class: 'sfill' });
    if (pct != null) fillEl.style.width = Math.max(0, Math.min(100, pct)) + '%';
    bar.appendChild(fillEl);
    return bar;
  }

  function etaText(sec) {
    if (sec == null) return '';
    if (sec < 60) return '~' + Math.max(1, Math.round(sec)) + ' S';
    if (sec < 3600) return '~' + Math.round(sec / 60) + ' MIN';
    return '~' + Math.round(sec / 3600) + ' H';
  }

  function renderSync(d) {
    var list = (d && Array.isArray(d.sensors) ? d.sensors : []).filter(function (s) {
      return s && typeof s === 'object';
    });
    if (!list.length) return fill(syncEl);
    var syncing = list.filter(function (s) {
      return s.sync && s.sync.active;
    });
    var down = list.filter(function (s) {
      return s.status !== 'online' || s.silent;
    });
    if (!syncing.length && !down.length) {
      syncEl.className = 'side-sync idle';
      return fill(
        syncEl,
        h('span', { class: 'ok', text: '● ' + list.length + ' / ' + list.length + ' IN SYNC' }),
      );
    }
    syncEl.className = 'side-sync';
    var done = 0;
    var total = 0;
    var known = true;
    var eta = 0;
    syncing.forEach(function (s) {
      done += num(s.sync.done);
      if (s.sync.total == null) known = false;
      else total += num(s.sync.total);
      if (s.sync.etaSec == null) known = false;
      else eta = Math.max(eta, num(s.sync.etaSec));
    });
    var head = syncing.length
      ? h(
          'span',
          { class: 'srow head' },
          h('span', { class: 'accent', text: '◐ SYNCING' }),
          h('span', { class: 'k', text: known ? etaText(eta) : '' }),
        )
      : h(
          'span',
          { class: 'srow head' },
          h('span', {
            class: 'amber',
            text: '○ ' + down.length + ' OF ' + list.length + ' NOT CONNECTED',
          }),
        );
    var overall = syncing.length
      ? [
          syncBar(known && total ? (done / total) * 100 : null, known && total ? '' : 'busy'),
          h('span', {
            class: 'k',
            text:
              done.toLocaleString() +
              (known && total ? ' / ' + total.toLocaleString() : '') +
              ' SESSIONS',
          }),
        ]
      : null;
    var rows = list.map(function (s) {
      var sy = s.sync || {};
      var label;
      var tone;
      var bar;
      if (sy.active) {
        label = sy.pct != null ? sy.pct + '%' : '…';
        tone = '';
        bar = syncBar(sy.pct, sy.pct != null ? '' : 'busy');
      } else if (s.status === 'online' && !s.silent) {
        label = '✓';
        tone = 'ok';
        bar = syncBar(100, 'done');
      } else {
        label = s.status === 'connecting' ? 'WAIT' : 'OFF';
        tone = 'amber';
        bar = syncBar(0, '');
      }
      var title = sy.active
        ? num(sy.done).toLocaleString() +
          (sy.total != null ? ' of ' + num(sy.total).toLocaleString() : '') +
          ' sessions' +
          (sy.behindMs != null ? ', ' + age(num(sy.behindMs)) + ' behind' : '')
        : s.status === 'online' && !s.silent
          ? 'Up to date'
          : str(s.lastError) || 'Waiting for the tunnel';
      return h(
        'a',
        { class: 'srow', href: sensorHref(s.name), title: title },
        h('span', { class: 'sname', text: str(s.name) }),
        bar,
        h('span', { class: 'slabel' + (tone ? ' ' + tone : ''), text: label }),
      );
    });
    fill(syncEl, head, overall, rows);
  }

  function loadSync() {
    api('api/sync')
      .then(function (d) {
        renderSync(d);
        var busy = (d.sensors || []).some(function (s) {
          return s && s.sync && s.sync.active;
        });
        setTimeout(loadSync, busy ? 2000 : 8000);
      })
      .catch(function () {
        setTimeout(loadSync, 8000);
      });
  }

  /** 1536 → "1.5 KB"; binary units, the way disks and file managers count. */
  function bytes(n) {
    n = num(n);
    var u = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    while (n >= 1024 && i < u.length - 1) {
      n /= 1024;
      i++;
    }
    return (i === 0 || n >= 10 ? Math.round(n) : n.toFixed(1)) + ' ' + u[i];
  }

  function daysWords(d) {
    d = num(d);
    if (d >= 730) return Math.round(d / 365) + ' years';
    if (d >= 60) return Math.round(d / 30) + ' months';
    return Math.max(1, Math.round(d)) + ' days';
  }

  /** "ok", "warn" or "low": the hub keeps everything, so its disk is worth watching. */
  function storageLevel(st) {
    if (!st || !st.disk) return 'ok';
    var left = st.daysLeft;
    if (num(st.disk.freePct) < 5 || (left != null && left < 14)) return 'low';
    if (num(st.disk.freePct) < 15 || (left != null && left < 60)) return 'warn';
    return 'ok';
  }

  /** One line for the sidebar: database size, growth, and a warning when the disk is short. */
  function storageLine(st) {
    if (!st) return null;
    var level = storageLevel(st);
    var tip =
      'Hub database ' +
      str(st.path) +
      ': ' +
      bytes(st.bytes) +
      ' (' +
      plural(num(st.sessions), 'session', 'sessions') +
      ', ' +
      plural(num(st.requests), 'request', 'requests') +
      ')' +
      (st.perDay ? ', growing about ' + bytes(st.perDay) + ' a day' : '') +
      (st.disk
        ? '. Disk: ' +
          bytes(st.disk.freeBytes) +
          ' free of ' +
          bytes(st.disk.totalBytes) +
          ' (' +
          num(st.disk.freePct) +
          '%)' +
          (st.daysLeft != null ? ', about ' + daysWords(st.daysLeft) + ' at this rate' : '')
        : '') +
      '. The hub keeps everything; Settings shows more.';
    return h(
      'a',
      { class: 'side-store ' + level, href: '#/settings', title: tip },
      h('span', { class: 'k', text: 'DB ' }),
      h('span', { text: bytes(st.bytes) }),
      st.perDay ? h('span', { class: 'k', text: ' · +' + bytes(st.perDay) + '/day' }) : null,
      level !== 'ok' && st.disk
        ? h('span', {
            class: 'side-store-warn',
            text:
              ' · disk ' +
              num(st.disk.freePct) +
              '% free' +
              (st.daysLeft != null ? ' ≈ ' + daysWords(st.daysLeft) : ''),
          })
        : null,
    );
  }

  function loadFleet() {
    return api('api/fleet').then(function (f) {
      state.fleet = f;
      fill(
        statsEl,
        h('div', { class: 'label', text: 'Tokens burned · 30 d' }),
        h('div', { class: 'value', text: compact(f.totals.tokens30) }),
      );
      fill(
        hubInfo,
        h('span', { class: 'mark', text: 'H' }),
        h(
          'span',
          { class: 'who' },
          h('span', { text: 'Local hub' }),
          h('span', {
            class: 'sub',
            text:
              (f.hub ? str(f.hub.host) + ':' + str(f.hub.port) + ' · ' : '') +
              plural(f.totals.sensors, 'sensor', 'sensors'),
          }),
          storageLine(f.storage),
        ),
      );
      renderBanner(f.banner);
      return f;
    });
  }

  // --- Fleet --------------------------------------------------------------------------------

  function diskNote(s, d) {
    var trend = d.trend;
    var pct = num(d.freePct);
    var est = '';
    if (trend && trend.daysLeft != null) {
      var days = num(trend.daysLeft);
      est =
        days >= 730
          ? Math.round(days / 365) + ' YEARS'
          : days >= 60
            ? Math.round(days / 30) + ' MONTHS'
            : Math.max(1, Math.round(days)) + ' DAYS';
    }
    if (s.silent || s.status !== 'online')
      return s.lastContact ? 'AS OF ' + ageCaps(Date.now() - s.lastContact) + ' AGO' : 'NO DATA';
    if (pct < 15) return est ? 'LOW · ≈ ' + est : 'LOW';
    if (est) return '≈ ' + est + ' LEFT';
    return trend ? 'NOT FILLING UP' : '—';
  }

  function diskBox(s) {
    var d = s.disk || {};
    var has = typeof d.freePct === 'number';
    var pct = num(d.freePct);
    var stale = s.silent || s.status !== 'online';
    var level = !has ? ' none' : stale ? ' stale' : pct < 15 ? ' low' : pct < 30 ? ' warn' : '';
    var note = has ? diskNote(s, d) : 'NO DATA';
    return h(
      'span',
      { class: 'dbox' + level },
      h('span', { class: 'dlabel', text: 'DISK FREE' }),
      h('span', { class: 'dpct', text: has ? pct + '%' : '—' }),
      h('span', { class: 'dmeter' }, sized(h('i'), 'width', has ? pct : 0)),
      h('span', {
        text: has ? gbNum(d.freeBytes) + ' OF ' + gbNum(d.totalBytes) + ' GB' : '',
      }),
      h('span', {
        class: 'dnote',
        title:
          note === '—'
            ? 'Time left appears after about 6 hours of disk samples'
            : 'Linear trend of the last 7 days of free space',
        text: note,
      }),
    );
  }

  function bars48(values) {
    var max = Math.max.apply(null, values.concat([1]));
    return h(
      'span',
      { class: 'bars48', 'aria-hidden': 'true' },
      values.map(function (v) {
        return sized(
          h('i', v ? null : { class: 'zero' }),
          'height',
          v ? Math.max(6, (v / max) * 100) : 4,
        );
      }),
    );
  }

  function instrument(s, i) {
    var live = s.status === 'online' && !s.silent;
    var catching = !!(s.sync && s.sync.active);
    var status = catching
      ? '◐ SYNCING' + (s.sync.pct != null ? ' ' + num(s.sync.pct) + '%' : '')
      : live
        ? '● LIVE · ' + ageCaps(Date.now() - (s.lastContact || s.lastOk || Date.now()))
        : s.status === 'connecting'
          ? '○ CONNECTING'
          : s.lastContact
            ? '○ SILENT · ' + ageCaps(Date.now() - s.lastContact)
            : '○ UNREACHABLE';
    var who = s.who24 || {};
    var mixKeys = ['ai-agent', 'scanner', 'human', 'crawler'];
    var mixMax = Math.max.apply(
      null,
      mixKeys
        .map(function (k) {
          return num(who[k]);
        })
        .concat([1]),
    );
    var hr = s.lastHour || { requests: 0, ips: 0, tokens: 0 };
    var probes = s.probes24 || [];
    return h(
      'a',
      {
        class: 'inst' + (live ? '' : ' silent'),
        href: sensorHref(s.name),
        'aria-label': 'Sensor ' + s.name,
      },
      h(
        'span',
        { class: 'row' },
        h('span', { class: 'k', text: 'SENSOR ' + (i < 9 ? '0' : '') + (i + 1) }),
        h('span', {
          class: 'k',
          title: s.outdated ? 'Older than the newest sensor in the fleet' : null,
          text: (s.version ? s.version : '—') + (s.outdated ? ' ↑' : ''),
        }),
      ),
      h('span', {
        class:
          'iname' + (str(s.name).length > 13 ? ' xlong' : str(s.name).length > 9 ? ' long' : ''),
        title: s.name,
        text: str(s.name).toUpperCase(),
      }),
      h(
        'span',
        { class: 'row' },
        h('span', { class: 'k', text: 'REGION' }),
        h('span', { text: s.region ? str(s.region).toUpperCase() : '—' }),
      ),
      publicHost(s)
        ? h(
            'span',
            { class: 'row' },
            h('span', { class: 'k', text: 'HOST' }),
            h('span', {
              class: 'host',
              title: (s.publicUrls || []).map(str).join('\n'),
              text:
                publicHost(s) + (s.publicUrls.length > 1 ? ' +' + (s.publicUrls.length - 1) : ''),
            }),
          )
        : null,
      h(
        'span',
        { class: 'row' },
        h('span', { class: 'k', text: 'STATUS' }),
        h('span', {
          class: catching ? 'accent' : live ? 'ok' : s.status === 'connecting' ? 'k' : 'amber',
          title: catching
            ? 'Catching up on what the trap recorded while the hub was away'
            : s.lastError || null,
          text: status,
        }),
      ),
      diskBox(s),
      h(
        'span',
        { class: 'stack' },
        h('span', { class: 'k', text: 'REQUESTS · 48 H' }),
        bars48(s.hourly || []),
      ),
      h(
        'span',
        { class: 'stack' },
        h('span', { class: 'k', text: 'LAST HOUR' }),
        h(
          'span',
          { class: 'pace' },
          (catching
            ? [
                ['—', 'REQ/MIN', 'Fills in when the catch-up ends'],
                ['—', 'IPS', 'Fills in when the catch-up ends'],
                ['—', 'TOKENS', 'Fills in when the catch-up ends'],
              ]
            : [
                [(num(hr.requests) / 60).toFixed(1), 'REQ/MIN', num(hr.requests) + ' requests'],
                [num(hr.ips).toLocaleString(), 'IPS', 'Distinct client addresses'],
                [hr.tokens ? compact(hr.tokens) : '0', 'TOKENS', 'Attacker tokens burned'],
              ]
          ).map(function (x) {
            return h(
              'span',
              { class: 'pv', title: x[2] },
              h('b', { text: x[0] }),
              h('span', { class: 'k', text: x[1] }),
            );
          }),
        ),
      ),
      h(
        'span',
        { class: 'stack' },
        h('span', { class: 'k', text: 'TOP PROBES · 24 H' }),
        probes.length
          ? probes.map(function (p) {
              return h(
                'span',
                { class: 'probe', title: str(p.example) },
                h('span', { class: 'p', text: str(p.probe) }),
                h('span', { class: 'n', text: num(p.hits).toLocaleString() }),
              );
            })
          : h('span', { class: 'muted', text: 'No probes yet' }),
      ),
      h(
        'span',
        { class: 'stack' },
        h('span', { class: 'k', text: 'WHO · 24 H' }),
        mixKeys.map(function (k) {
          return h(
            'span',
            { class: 'mix' },
            h('span', { text: SHORT[k].toUpperCase() }),
            hbar((num(who[k]) / mixMax) * 100, k),
            h('span', { class: 'n', text: num(who[k]) }),
          );
        }),
      ),
      h(
        'span',
        { class: 'row end' },
        h('span', { class: 'k', text: 'TOKENS' }),
        h('span', { text: s.tokens ? compact(s.tokens) : '—' }),
      ),
    );
  }

  var CARD_LINK = {
    canary: function (c) {
      return c.data && c.data.actor ? [actorHref(c.data.actor), 'Actor ' + c.data.actor] : null;
    },
    campaign: function () {
      return ['#/live', 'Watch the live feed'];
    },
    silent: function (c) {
      return c.sensor ? [sensorHref(c.sensor), c.sensor] : null;
    },
    disk: function (c) {
      return c.sensor ? [sensorHref(c.sensor), c.sensor] : null;
    },
    version: function () {
      return [
        'https://github.com/iam1980/agent-trap/blob/main/deploy/README.md#on-a-vps-internet-wide-scanners',
        'How to update',
      ];
    },
  };
  function attentionCard(c) {
    var l = CARD_LINK[c.type] ? CARD_LINK[c.type](c) : null;
    var ext = l && /^https:/.test(l[0]);
    return h(
      'div',
      { class: 'eye ' + (CARD_LINK[c.type] ? 'eye-' + c.type : '') },
      h('h3', { text: str(c.title) }),
      h(
        'p',
        null,
        str(c.body) + ' ',
        l
          ? h('a', {
              href: l[0],
              text: l[1],
              target: ext ? '_blank' : null,
              rel: ext ? 'noopener noreferrer' : null,
            })
          : null,
      ),
    );
  }

  function nextPort(sensors) {
    var max = 9090;
    sensors.forEach(function (s) {
      var m = /^https?:\/\/(localhost|127\.0\.0\.1):(\d+)/.exec(str(s.url));
      if (m) max = Math.max(max, Number(m[2]));
    });
    return max + 1;
  }
  var SETUP_URL =
    'https://raw.githubusercontent.com/iam1980/agent-trap/main/deploy/vps/setup-ubuntu.sh';
  function addTrapCommands(port) {
    return [
      '# on the new VPS (same secret as your other traps)',
      'curl -fsSLO ' + SETUP_URL + ' && sudo AGENT_TRAP_SECRET=<fleet secret> bash setup-ubuntu.sh',
      '# on this machine',
      'ssh -fN -L ' + port + ':127.0.0.1:9090 root@<vps-ip>',
      // The image is distroless: no shell, no cat. Its own node prints the token.
      'ssh root@<vps-ip> "sudo docker exec agent-trap /nodejs/bin/node -e ' +
        "\\\"process.stdout.write(require('fs').readFileSync('/data/hub-token','utf8'))\\\"\"",
      'agent-trap hub add <name> http://localhost:' + port + ' --token=<hub-token>',
    ].join('\n');
  }
  function copyBox(text) {
    var btn = h(
      'button',
      { type: 'button', class: 'copy' },
      icon(['M8 8h12v12H8z', 'M16 8V4H4v12h4']),
      h('span', { class: 'label', text: 'Copy commands' }),
    );
    btn.addEventListener('click', function () {
      copy(text, btn);
    });
    return h('div', { class: 'cmd' }, h('pre', { text: text }), btn);
  }

  function fleetView(gen) {
    loadFleet()
      .then(function (f) {
        if (gen !== state.gen) return;
        var t = f.totals;
        var regions = (t.regions || []).map(str);
        var max = Math.max.apply(
          null,
          f.daily
            .map(function (d) {
              return num(d.sessions);
            })
            .concat([1]),
        );
        var cards = (f.attention || []).slice(0, 4);
        setMain(
          h(
            'section',
            { class: 'band' },
            h(
              'div',
              { class: 'band-main' },
              h(
                'div',
                { class: 'band-eyebrow' },
                h('span', { text: 'FLEET STATUS · LIVE' }),
                svg(
                  'svg',
                  {
                    width: 18,
                    height: 18,
                    viewBox: '0 0 24 24',
                    fill: 'none',
                    stroke: 'currentColor',
                    'stroke-width': 1.4,
                    'aria-hidden': 'true',
                  },
                  svg('circle', { cx: 12, cy: 12, r: 7 }),
                  svg('path', { d: 'M12 2v6M12 16v6M2 12h6M16 12h6' }),
                ),
              ),
              h('h1', {
                class: 'band-title',
                text: t.online + ' of ' + plural(t.sensors, 'trap', 'traps') + ' live',
              }),
              h('p', {
                class: 'band-lede',
                text:
                  plural(num(t.sessions30), 'session', 'sessions') +
                  ' and ' +
                  compact(t.tokens30) +
                  ' attacker tokens in the last 30 days' +
                  (regions.length ? ' across ' + listing(regions) : '') +
                  '.',
              }),
              h(
                'div',
                { class: 'band-foot' },
                h('a', { class: 'btn-big', href: '#/live' }, 'Open live feed', icon(ARROW)),
                h(
                  'span',
                  { class: 'hubver' },
                  h('span', { text: 'HUB V' + str(f.hub ? f.hub.version : '') }),
                  h('span', { text: 'LOCAL · SQLITE' }),
                ),
              ),
            ),
            h(
              'div',
              { class: 'insts-wrap' },
              f.sensors.length
                ? h('div', { class: 'insts' }, f.sensors.map(instrument))
                : h('p', { class: 'muted pad', text: 'No sensors yet: add one on the right.' }),
            ),
          ),
          h(
            'div',
            { class: 'page' },
            h(
              'section',
              { class: 'page-main eyes' },
              h('h2', { class: 'big-title', text: 'Needs your eyes' }),
              cards.length
                ? h('div', { class: 'eye-grid' }, cards.map(attentionCard))
                : h('p', {
                    class: 'calm',
                    text: 'Nothing needs you. Every sensor answers, disks are fine and no canary crossed sensors in the last day.',
                  }),
              h(
                'a',
                { class: 'more', href: '#/live' },
                'All events in the live feed',
                icon(OUT, 14),
              ),
            ),
            h(
              'aside',
              { class: 'page-side' },
              h(
                'section',
                { class: 'addtrap' },
                h(
                  'div',
                  { class: 'head' },
                  h('h2', { class: 'big-title', text: 'Add a trap' }),
                  h('a', {
                    href: 'https://github.com/iam1980/agent-trap/blob/main/deploy/README.md#fleet-hub-optional',
                    target: '_blank',
                    rel: 'noopener noreferrer',
                    text: 'VPS guide',
                  }),
                ),
                copyBox(addTrapCommands(nextPort(f.sensors))),
                h('p', {
                  class: 'foot',
                  text: 'Every trap keeps working on its own, with its own dashboard. This hub runs on your machine as an optional add-on: it only reads from the traps over SSH, and closing it changes nothing on them.',
                }),
              ),
              h(
                'div',
                { class: 'tiles' },
                h(
                  'a',
                  { class: 'tile-link', href: '#/traffic' },
                  icon(['M3 3v18h18', 'm7 15 4-4 3 3 5-6'], 26),
                  h('span', { text: 'Traffic charts' }),
                ),
                h(
                  'a',
                  {
                    class: 'tile-link',
                    href: 'https://github.com/iam1980/agent-trap#readme',
                    target: '_blank',
                    rel: 'noopener noreferrer',
                  },
                  icon(['M4 5a2 2 0 0 1 2-2h12v16H6a2 2 0 0 0-2 2z', 'M4 21V5'], 26),
                  h('span', { text: 'Documentation' }),
                ),
              ),
              h(
                'section',
                { class: 'perday' },
                h(
                  'div',
                  { class: 'head' },
                  h('span', { class: 'h', text: 'Sessions per day' }),
                  h('a', { href: '#/traffic', text: 'View' }),
                ),
                h('span', {
                  class: 'muted small',
                  text: 'Events can lag a few seconds behind the sensors',
                }),
                h(
                  'span',
                  { class: 'minibars' },
                  f.daily.map(function (d, i) {
                    var b = sized(
                      h('i', { class: i === f.daily.length - 1 ? 'today' : null }),
                      'height',
                      d.sessions ? Math.max(4, (num(d.sessions) / max) * 100) : 2,
                    );
                    b.title =
                      shortDay(d.day) + ': ' + plural(num(d.sessions), 'session', 'sessions');
                    return b;
                  }),
                ),
              ),
            ),
          ),
        );
      })
      .catch(fail);
  }

  // --- Live feed ----------------------------------------------------------------------------

  var KIND_CAT = {
    'ai-agent': 'AGENT',
    scanner: 'SCANNER',
    human: 'HUMAN',
    crawler: 'CRAWLER',
    unclassified: 'UNKNOWN',
  };
  function eventKind(e) {
    if (e.type === 'canary.reused') return 'CANARY';
    if (e.type === 'capture') return 'CAPTURE';
    if (e.type === 'sensor.reset') return 'SYSTEM';
    return KIND_CAT[catClass(e.category)];
  }
  function firstField(d) {
    var f = d.fields && typeof d.fields === 'object' ? d.fields : {};
    var k = Object.keys(f)[0];
    return k ? [k, str(f[k])] : null;
  }
  function eventTitle(e) {
    var d = e.data || {};
    switch (e.type) {
      case 'request':
        return (
          str(d.method) +
          ' ' +
          str(d.path) +
          qs(d.query) +
          (d.node ? ' · ' + pretty(d.node).toLowerCase() : '')
        );
      case 'session.new':
        return 'New visitor from ' + str(d.ip) + (d.tool ? ' · ' + str(d.tool) : '');
      case 'reclassified':
        return 'Reclassified: ' + (CAT[d.from] || str(d.from)) + ' → ' + (CAT[d.to] || str(d.to));
      case 'canary.reused':
        return (
          pretty(d.kind || 'credential') +
          ' reused' +
          (d.issuedOn && d.crossSensor ? ', issued on ' + str(d.issuedOn.sensor) : '')
        );
      case 'capture': {
        var f = firstField(d);
        return f
          ? f[0] + ': "' + f[1].slice(0, 60) + (f[1].length > 60 ? '…' : '') + '"'
          : 'Form captured on ' + str(d.path);
      }
      case 'sensor.reset':
        return 'Store was reset; re-reading from the start';
      default:
        return str(e.type);
    }
  }
  function eventHeadline(e) {
    var d = e.data || {};
    var c = catClass(e.category);
    switch (e.type) {
      case 'request':
        return pretty(d.node);
      case 'session.new':
        return c === 'ai-agent'
          ? 'New AI agent'
          : c === 'unclassified'
            ? 'New visitor'
            : 'New ' + CAT[c].toLowerCase();
      case 'reclassified':
        return (
          'Now ' +
          (catClass(d.to) === 'ai-agent'
            ? 'an AI agent'
            : 'a ' + str(CAT[catClass(d.to)]).toLowerCase())
        );
      case 'canary.reused':
        return 'Canary reused';
      case 'capture':
        return 'It told us';
      case 'sensor.reset':
        return 'Sensor reset';
      default:
        return str(e.type);
    }
  }

  function liveView(gen) {
    var filter = { sensor: pref('hub.live.sensor') || '', kind: 'ALL' };
    var paused = false;
    var events = [];
    var pending = [];
    var selected = null;
    var list = h('ol', { class: 'stream-list' });
    var dot = h('span', { class: 'stream-state' });
    var pauseBtn = h('button', { type: 'button', class: 'ghost' });
    var chipsEl = h('div', { class: 'stream-chips', role: 'group', 'aria-label': 'Event kind' });
    var inspector = h(
      'aside',
      { class: 'inspector', 'aria-label': 'Event inspector' },
      h('p', { class: 'muted', text: 'Select an event to inspect it.' }),
    );

    function setPaused(p) {
      paused = p;
      fill(dot, h('i'), p ? 'PAUSED' : 'STREAMING');
      dot.className = 'stream-state' + (p ? ' paused' : '');
      pauseBtn.textContent = p ? 'Resume' : 'Pause';
      if (!p && pending.length) {
        events = events.concat(pending).slice(-2000);
        pending = [];
        redraw();
      }
    }
    pauseBtn.addEventListener('click', function () {
      setPaused(!paused);
    });

    function shown(e) {
      if (filter.sensor && e.sensor !== filter.sensor) return false;
      return filter.kind === 'ALL' || eventKind(e) === filter.kind;
    }
    // The feed holds the newest events of every kind; a filter backfills its own newest 300
    // from the hub, so a rare agent visit is not lost behind hours of scanner noise.
    function backfill() {
      if (filter.kind === 'ALL' && !filter.sensor) return;
      var q = 'api/events?limit=300&kind=' + encodeURIComponent(filter.kind);
      if (filter.sensor) q += '&sensor=' + encodeURIComponent(filter.sensor);
      var want = filter.kind + '|' + filter.sensor;
      api(q)
        .then(function (r) {
          if (gen !== state.gen || want !== filter.kind + '|' + filter.sensor) return;
          var seen = {};
          events.forEach(function (e) {
            seen[e.seq] = true;
          });
          var extra = r.events.filter(function (e) {
            return !seen[e.seq];
          });
          if (!extra.length) return;
          events = events.concat(extra).sort(function (a, b) {
            return a.seq - b.seq;
          });
          redraw();
        })
        .catch(function () {});
    }
    function drawChips() {
      fill(
        chipsEl,
        ['ALL', 'AGENT', 'SCANNER', 'CANARY', 'CAPTURE'].map(function (k) {
          return h('button', {
            type: 'button',
            class: 'chip' + (filter.kind === k ? ' on' : ''),
            'aria-pressed': filter.kind === k ? 'true' : 'false',
            text: k,
            onclick: function () {
              filter.kind = k;
              drawChips();
              redraw();
              backfill();
            },
          });
        }),
      );
    }
    function row(e) {
      var kind = eventKind(e);
      var b = h(
        'button',
        {
          type: 'button',
          class: 'ev' + (selected && selected.seq === e.seq ? ' picked' : ''),
          onclick: function () {
            pick(e);
          },
        },
        h('span', { class: 'ev-time', title: time(e.ts), text: clock(e.ts) }),
        h('span', { class: 'ev-sensor', text: str(e.sensor) }),
        h(
          'span',
          { class: 'ev-body' },
          h('span', { class: 'kind k-' + kind.toLowerCase(), text: kind }),
          h('span', { class: 'ev-title', text: eventTitle(e) }),
        ),
      );
      return h('li', null, b);
    }
    function redraw() {
      var rows = events.filter(shown).slice(-300).reverse();
      fill(
        list,
        rows.length ? rows.map(row) : [h('li', { class: 'empty', text: 'No events match.' })],
      );
      if (!selected && rows.length) pick(rows[0]);
    }

    function field(k, v) {
      return h('div', { class: 'f' }, h('dt', { text: k }), h('dd', { text: str(v) || '—' }));
    }
    function pick(e) {
      selected = e;
      Array.prototype.forEach.call(list.querySelectorAll('.ev'), function (x) {
        x.classList.remove('picked');
      });
      var d = e.data || {};
      var kind = eventKind(e);
      var callout = h('div', { class: 'callout c-' + kind.toLowerCase() });
      var fields = h('dl', { class: 'fields' });
      var others = h('div', { class: 'others' });
      var label =
        e.type === 'capture'
          ? 'CAPTURE'
          : e.type === 'request' || e.type === 'canary.reused'
            ? 'REQUEST'
            : 'SESSION';
      fill(
        inspector,
        h(
          'div',
          null,
          h('div', { class: 'stamp', text: clock(e.ts) + ' · ' + str(e.sensor).toUpperCase() }),
          h('h1', { class: 'insp-title', text: eventHeadline(e) }),
        ),
        callout,
        h('div', null, sectionLabel(label), fields),
        h('div', null, sectionLabel('ON OTHER SENSORS'), others),
      );
      redrawSelection();

      var base = [];
      if (e.type === 'capture') {
        var f = d.fields && typeof d.fields === 'object' ? d.fields : {};
        Object.keys(f)
          .slice(0, 4)
          .forEach(function (k) {
            base.push(['FIELD · ' + k, str(f[k]).slice(0, 200)]);
          });
        base.push(['PATH', d.path], ['VIA', d.via], ['CLIENT', d.ip]);
      } else if (e.type === 'request') {
        base.push(
          ['METHOD', d.method],
          ['PATH', str(d.path) + qs(d.query)],
          ['CLIENT', d.ip],
          ['STATUS', d.status],
          ['DECOY', pretty(d.node)],
        );
        if (Array.isArray(d.markers) && d.markers.length)
          base.push(['MARKERS', d.markers.join(', ')]);
      } else if (e.type === 'canary.reused') {
        base.push(
          ['TOKEN KIND', pretty(d.kind)],
          ['ISSUED ON', d.issuedOn ? d.issuedOn.sensor : '—'],
          ['ISSUED AT', d.issuedAt ? time(d.issuedAt) : '—'],
          ['USED AT', time(e.ts)],
        );
      } else if (e.type === 'session.new') {
        base.push(['CLIENT', d.ip], ['USER AGENT', d.userAgent], ['TOOL', d.tool]);
      } else if (e.type === 'reclassified') {
        base.push(['BEFORE', CAT[catClass(d.from)]], ['AFTER', CAT[catClass(d.to)]]);
      }
      fill(
        fields,
        base.map(function (x) {
          return field(x[0], x[1]);
        }),
      );
      fill(callout, h('b', { text: kind === 'SYSTEM' ? 'Sensor store reset' : 'Loading…' }));
      if (!e.session) {
        fill(
          callout,
          h('b', { text: 'Sensor store reset' }),
          h('span', {
            text: 'The hub re-reads this sensor from the start; nothing is lost on the hub.',
          }),
        );
        fill(others, h('p', { class: 'muted', text: 'Not a visitor event.' }));
        return;
      }
      api('api/sessions/' + encodeURIComponent(e.sensor) + '/' + encodeURIComponent(e.session))
        .then(function (r) {
          if (selected !== e) return;
          var s = r.session;
          var cls =
            CAT[catClass(s.category)] +
            (s.confidence && /^(high|medium|low)$/.test(s.confidence) ? ' · ' + s.confidence : '');
          fields.appendChild(field('CLASS', cls));
          if (s.tool) fields.appendChild(field('TOOL', s.tool));
          var title, text;
          if (e.type === 'canary.reused') {
            var cross = d.issuedOn && d.issuedOn.sensor !== e.sensor;
            title = cross ? 'Issued on another sensor' : 'Issued on this sensor';
            text =
              str(d.issuedOn ? d.issuedOn.sensor : 'A sensor') +
              ' handed this ' +
              str(d.kind || 'credential').replace(/_/g, ' ') +
              ' to session ' +
              str(d.issuedOn ? d.issuedOn.id : '?') +
              (d.issuedAt
                ? ' at ' +
                  hm(d.issuedAt) +
                  ' UTC. It came back ' +
                  span(e.ts - d.issuedAt) +
                  ' later.'
                : '.');
          } else if (e.type === 'capture') {
            title = 'Free text captured';
            var ff = firstField(d);
            text = ff
              ? '"' + ff[1].slice(0, 300) + '"'
              : 'A form was submitted on ' + str(d.path) + '.';
          } else {
            title = cls;
            text =
              'Session ' +
              str(s.id) +
              ': ' +
              plural(num(s.requestCount), 'request', 'requests') +
              ', AI score ' +
              num(s.score) +
              ', ' +
              compact(s.tokens) +
              ' tokens served.' +
              (s.userAgent ? ' ' + str(s.userAgent).slice(0, 140) : '');
          }
          fill(
            callout,
            h('b', { text: title }),
            h('span', { text: text }),
            r.actor
              ? h('a', { href: actorHref(r.actor), text: 'Open actor ' + str(r.actor) })
              : h('a', { href: sessionHref(e.sensor, e.session), text: 'Open session' }),
          );
          return (
            s.ip ? api('api/sessions?ip=' + encodeURIComponent(s.ip)) : Promise.resolve([])
          ).then(function (same) {
            if (selected !== e) return;
            var f = state.fleet ? state.fleet.sensors : [];
            var rows = f
              .filter(function (x) {
                return x.name !== e.sensor;
              })
              .map(function (x) {
                var linked = r.linked.filter(function (l) {
                  return l.sensor === x.name;
                });
                var ip = same.filter(function (l) {
                  return l.sensor === x.name;
                });
                var v;
                if (linked.length)
                  v =
                    'same actor · ' +
                    plural(
                      linked.reduce(function (a, l) {
                        return a + num(l.requestCount);
                      }, 0),
                      'request',
                      'requests',
                    );
                else if (ip.length)
                  v =
                    'same address · ' +
                    plural(
                      ip.reduce(function (a, l) {
                        return a + num(l.requestCount);
                      }, 0),
                      'request',
                      'requests',
                    ) +
                    ', last ' +
                    ago(ip[0].lastSeenAt);
                else
                  v =
                    x.status !== 'online'
                      ? 'not seen (sensor silent, will sync when back)'
                      : 'not seen';
                return h(
                  'div',
                  { class: 'other' + (linked.length || ip.length ? ' hit' : '') },
                  h('b', { text: x.name }),
                  h('span', { text: v }),
                );
              });
            fill(
              others,
              rows.length ? rows : [h('p', { class: 'muted', text: 'No other sensors.' })],
            );
          });
        })
        .catch(function () {
          fill(
            callout,
            h('b', { text: 'Session not stored' }),
            h('span', {
              text: 'The hub has no record of this session (pruned or not synced yet).',
            }),
          );
        });
    }
    function redrawSelection() {
      Array.prototype.forEach.call(list.querySelectorAll('li'), function (li, i) {
        var rows = events.filter(shown).slice(-300).reverse();
        var b = li.querySelector('.ev');
        if (b && rows[i] && selected && rows[i].seq === selected.seq) b.classList.add('picked');
      });
    }

    loadFleet()
      .then(function (f) {
        if (gen !== state.gen) return;
        var sel = h(
          'select',
          { 'aria-label': 'Sensor' },
          [['', 'All sensors']]
            .concat(
              f.sensors.map(function (s) {
                return [s.name, s.name];
              }),
            )
            .map(function (o) {
              var opt = h('option', { value: o[0], text: o[1] });
              if (o[0] === filter.sensor) opt.selected = true;
              return opt;
            }),
        );
        sel.addEventListener('change', function () {
          filter.sensor = sel.value;
          pref('hub.live.sensor', sel.value);
          selected = null;
          redraw();
          backfill();
        });
        setPaused(false);
        drawChips();
        setMain(
          h(
            'div',
            { class: 'live' },
            h(
              'section',
              { class: 'stream', 'aria-label': 'Event stream' },
              h(
                'div',
                { class: 'stream-head' },
                icon(['M3 12h4l3-7 4 14 3-7h4']),
                h('span', { class: 'stream-title', text: 'Live feed' }),
                dot,
                h('span', { class: 'grow' }),
                pauseBtn,
                h('label', { class: 'filter' }, icon(['M3 5h18l-7 8v6l-4 2v-8z'], 16), sel),
              ),
              chipsEl,
              list,
            ),
            inspector,
          ),
        );
        return api('api/events?limit=300');
      })
      .then(function (r) {
        if (!r || gen !== state.gen) return;
        events = r.events;
        redraw();
        backfill();
        var after = r.lastSeq;
        (function poll() {
          if (gen !== state.gen) return;
          api('api/events?after=' + after + '&wait=25&limit=500')
            .then(function (n) {
              if (gen !== state.gen) return;
              after = n.lastSeq;
              if (n.events.length) {
                if (paused) pending = pending.concat(n.events).slice(-2000);
                else {
                  events = events.concat(n.events).slice(-2000);
                  redraw();
                }
              }
              poll();
            })
            .catch(function () {
              setTimeout(poll, 5000);
            });
        })();
      })
      .catch(fail);
  }

  // --- Traffic ------------------------------------------------------------------------------

  function axis(max) {
    return h(
      'div',
      { class: 'yaxis' },
      h('span', { text: compact(max) }),
      h('span', { text: compact(Math.round(max / 2)) }),
      h('span', { text: '0' }),
    );
  }
  function xaxis(days) {
    var n = days.length;
    var step = Math.max(1, Math.ceil(n / 8));
    var labels = [];
    for (var i = n - 1; i >= 0; i -= step)
      labels.unshift(
        sized(h('span', { text: shortDay(days[i].day) }), 'left', ((i + 0.5) / n) * 100),
      );
    return h('div', { class: 'xaxis' }, labels);
  }
  function niceMax(v) {
    if (v <= 4) return 4;
    var p = Math.pow(10, Math.floor(Math.log10(v)));
    var m = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find(function (x) {
      return x * p >= v;
    });
    return m * p;
  }
  function chart(days, H, bar) {
    return h(
      'div',
      { class: 'chart' },
      axis(H),
      h('div', { class: 'plot' }, days.map(bar)),
      h('span'),
      xaxis(days),
    );
  }

  /** Which hostname visitors used; names nobody gave the trap are counted together. */
  function hostsSection(hosts, since) {
    return h(
      'section',
      { class: 'tsec hosts' },
      h(
        'div',
        { class: 'tsec-head ruled' },
        h('h2', { text: 'Which hostname they used' }),
        h('span', { class: 'mono-label', text: 'YOUR OWN VISITS LEFT OUT' }),
      ),
      h('p', {
        class: 'muted small',
        text:
          'The name in the request, which the visitor chooses. Scanners that sweep addresses use ' +
          'the IP; someone who found a name uses the name.' +
          (since
            ? ' Counted since ' + time(since) + '.'
            : ' Nothing recorded yet: sensors need version 0.6.6 or later.'),
      }),
      table(
        [
          ['Hostname'],
          ['Sensor'],
          ['IPs', 'num'],
          ['Sessions', 'num'],
          ['AI agents', 'num'],
          ['Requests', 'num'],
          ['Last seen'],
        ],
        hosts.map(function (x) {
          var ex = Array.isArray(x.examples) ? x.examples : [];
          return h(
            'tr',
            { class: 'row' },
            h(
              'td',
              { class: x.kind === 'name' ? 'mono' : null },
              x.kind === 'name'
                ? str(x.host)
                : x.kind === 'ip'
                  ? 'By IP address'
                  : 'Names that are not the trap’s',
              ex.length
                ? h('div', { class: 'muted small mono', text: ex.map(str).join(', ') })
                : null,
            ),
            h('td', { class: 'mono nowrap', text: str(x.sensor) }),
            h('td', { class: 'num', text: num(x.ips).toLocaleString() }),
            h('td', { class: 'num', text: num(x.sessions).toLocaleString() }),
            h('td', { class: 'num', text: num(x.agents).toLocaleString() }),
            h('td', { class: 'num', text: num(x.requests).toLocaleString() }),
            h('td', {
              class: 'nowrap',
              title: x.lastSeen ? time(x.lastSeen) : null,
              text: x.lastSeen ? ago(x.lastSeen) : 'never',
            }),
          );
        }),
        'No hostnames known yet.',
      ),
    );
  }

  function trafficView(gen, sensor, range) {
    var daysN = /^(7|30|90)$/.test(range) ? Number(range) : 30;
    Promise.all([
      loadFleet(),
      api('api/traffic?days=' + daysN + (sensor ? '&sensor=' + encodeURIComponent(sensor) : '')),
    ])
      .then(function (r) {
        if (gen !== state.gen) return;
        var f = r[0],
          days = r[1].days,
          nodes = r[1].nodes || [],
          hosts = r[1].hosts || [];
        var totalSessions = 0,
          totalTokens = 0,
          maxS = 0,
          maxT = 0,
          peak = null;
        days.forEach(function (d) {
          var t = ORDER.reduce(function (a, c) {
            return a + num(d.byCategory[c]);
          }, 0);
          totalSessions += t;
          totalTokens += num(d.tokens);
          maxS = Math.max(maxS, t);
          maxT = Math.max(maxT, num(d.tokens));
          if (!peak || num(d.tokens) > num(peak.tokens)) peak = d;
        });
        var HS = niceMax(maxS),
          HT = niceMax(maxT);
        var go = function (s, rg) {
          location.hash =
            '#/traffic' +
            (s ? '/' + encodeURIComponent(s) : '/') +
            (rg && rg !== 30 ? '/' + rg : '');
        };
        var sel = h(
          'select',
          { 'aria-label': 'Sensor' },
          [['', 'All sensors']]
            .concat(
              f.sensors.map(function (s) {
                return [s.name, s.name];
              }),
            )
            .map(function (o) {
              var opt = h('option', { value: o[0], text: o[1] });
              if (o[0] === (sensor || '')) opt.selected = true;
              return opt;
            }),
        );
        sel.addEventListener('change', function () {
          go(sel.value, daysN);
        });
        var rangeSel = h(
          'select',
          { 'aria-label': 'Range' },
          [7, 30, 90].map(function (n) {
            var opt = h('option', { value: n, text: 'Last ' + n + ' days' });
            if (n === daysN) opt.selected = true;
            return opt;
          }),
        );
        rangeSel.addEventListener('change', function () {
          go(sensor, Number(rangeSel.value));
        });
        var csv = h(
          'button',
          {
            type: 'button',
            class: 'icon-btn',
            'aria-label': 'Download CSV',
            title: 'Download CSV',
          },
          icon(['M12 4v11', 'M7 10l5 5 5-5', 'M4 20h16'], 20),
        );
        csv.addEventListener('click', function () {
          var lines = [['day'].concat(ORDER, ['tokens']).join(',')].concat(
            days.map(function (d) {
              return [d.day]
                .concat(
                  ORDER.map(function (c) {
                    return num(d.byCategory[c]);
                  }),
                  [num(d.tokens)],
                )
                .join(',');
            }),
          );
          download(
            'agent-trap-traffic' + (sensor ? '-' + sensor.replace(/[^\w.-]/g, '') : '') + '.csv',
            'text/csv',
            lines.join('\n') + '\n',
          );
        });
        var nodeTotal = nodes.reduce(function (a, n) {
          return a + n.requests;
        }, 0);
        var nodeMax = nodes.length ? nodes[0].requests : 1;
        setMain(
          h(
            'div',
            { class: 'traffic' },
            pageHead('Traffic', 'Events can lag a few seconds behind the sensors', [
              h('label', { class: 'plain-select' }, sel),
              h('label', { class: 'plain-select' }, rangeSel),
              h('span', { class: 'plain-label', title: 'One bar per day', text: 'Daily' }),
              csv,
            ]),
            h(
              'section',
              { class: 'tsec' },
              h(
                'div',
                { class: 'tsec-head' },
                h('h2', { text: 'Sessions' }),
                h('span', { class: 'big', text: totalSessions.toLocaleString() }),
              ),
              h(
                'div',
                { class: 'legend' },
                ORDER.slice(0, 4).map(function (c) {
                  return h('span', null, h('i', { class: 'swatch ' + c }), CAT[c].toUpperCase());
                }),
              ),
              chart(days, HS, function (d) {
                var col = h('span', { class: 'col', title: shortDay(d.day) });
                ORDER.slice(0, 4).forEach(function (c) {
                  var v = num(d.byCategory[c]);
                  if (v) {
                    var seg = sized(h('i', { class: 'seg ' + c }), 'height', (v / HS) * 100);
                    seg.title = shortDay(d.day) + ': ' + v + ' ' + CAT[c];
                    col.appendChild(seg);
                  }
                });
                var u = num(d.byCategory.unclassified);
                if (u) {
                  var useg = sized(h('i', { class: 'seg unclassified' }), 'height', (u / HS) * 100);
                  useg.title = shortDay(d.day) + ': ' + u + ' unclassified';
                  col.appendChild(useg);
                }
                return col;
              }),
            ),
            h(
              'section',
              { class: 'tsec' },
              h(
                'div',
                { class: 'tsec-head' },
                h('h2', { text: 'Tokens burned' }),
                h('span', { class: 'big', text: compact(totalTokens) }),
              ),
              chart(days, HT, function (d) {
                var b = sized(
                  h('i', { class: 'tbar' + (peak && d === peak && num(d.tokens) ? ' peak' : '') }),
                  'height',
                  (num(d.tokens) / HT) * 100,
                );
                b.title = shortDay(d.day) + ': ' + compact(d.tokens) + ' tokens';
                return h('span', { class: 'col' }, b);
              }),
              h('p', {
                class: 'muted small',
                text:
                  'Each session’s tokens count on the day it was last active.' +
                  (peak && num(peak.tokens)
                    ? ' Biggest day: ' +
                      shortDay(peak.day) +
                      ', ' +
                      compact(peak.tokens) +
                      ' tokens.'
                    : ''),
              }),
            ),
            h(
              'section',
              { class: 'tsec decoys' },
              h(
                'div',
                { class: 'tsec-head ruled' },
                h('h2', { text: 'Where the requests went' }),
                h('span', { class: 'mono-label', text: 'DECOY · SHARE OF REQUESTS' }),
              ),
              nodes.length
                ? nodes.map(function (n) {
                    return h(
                      'div',
                      { class: 'decoy' },
                      h(
                        'span',
                        null,
                        pretty(n.node),
                        h('span', { class: 'note', text: str(n.node) }),
                      ),
                      hbar((n.requests / nodeMax) * 100),
                      h('span', {
                        class: 'v',
                        text:
                          compact(n.requests) +
                          ' · ' +
                          Math.round((n.requests / Math.max(1, nodeTotal)) * 100) +
                          '%',
                      }),
                    );
                  })
                : h('p', { class: 'muted', text: 'No requests in this range.' }),
            ),
            hostsSection(hosts, num(r[1].hostsSince)),
          ),
        );
      })
      .catch(fail);
  }

  // --- Sessions -----------------------------------------------------------------------------

  function sessionRows(rows, withSensor) {
    return rows.map(function (x) {
      return linkRow(sessionHref(x.sensor, x.id), [
        h('td', { class: 'nowrap', title: time(x.lastSeenAt), text: ago(x.lastSeenAt) }),
        withSensor ? h('td', { class: 'mono nowrap', text: str(x.sensor) }) : null,
        h(
          'td',
          null,
          catBadge(x.category, x.confidence, x.tool),
          yoursMark(x.yours),
          saidMark(x.disclosed),
        ),
        h('td', null, badge(x.label, x.score)),
        h('td', { class: 'mono nowrap', text: str(x.ip) }),
        h('td', { class: 'num', text: num(x.requestCount) }),
        h('td', { class: 'num', text: x.tokens ? compact(x.tokens) : '' }),
        h('td', { class: 'ua wrap', text: str(x.userAgent) || '(none)' }),
      ]);
    });
  }
  function sessionCols(withSensor) {
    return [
      ['Last seen', null, 'last'],
      withSensor ? ['Sensor', null, 'sensor'] : null,
      ['Who', null, 'who'],
      ['AI score', null, 'score'],
      ['Client', null, 'ip'],
      ['Requests', 'num', 'requests'],
      ['Tokens', 'num', 'tokens'],
      ['User-Agent', null, 'ua'],
    ].filter(Boolean);
  }

  // Sort keys the hub accepts, and the direction a first click sorts in.
  var SORT_FIRST = {
    last: 'desc',
    first: 'desc',
    sensor: 'asc',
    who: 'asc',
    score: 'desc',
    ip: 'asc',
    requests: 'desc',
    tokens: 'desc',
    ua: 'asc',
  };
  var SORT_NAME = {
    last: 'last seen',
    first: 'first seen',
    sensor: 'sensor',
    who: 'category',
    score: 'AI score',
    ip: 'address',
    requests: 'requests',
    tokens: 'tokens',
    ua: 'user agent',
  };
  var WHO_CHIPS = [
    ['', 'ALL'],
    ['ai-agent', 'AI AGENT'],
    ['scanner', 'SCANNER'],
    ['human', 'HUMAN'],
    ['crawler', 'CRAWLER'],
    ['unclassified', 'UNCLASSIFIED'],
  ];

  function hashParams() {
    var i = location.hash.indexOf('?');
    return new URLSearchParams(i < 0 ? '' : location.hash.slice(i + 1));
  }

  function sessionsView(gen, filter) {
    var isSensor = filter && filter.sensor;
    var pathWho = (!isSensor && filter && filter.category) || '';
    var base = location.hash.split('?')[0] || '#/';
    var params = hashParams();
    var wantSort = params.get('sort');
    var wantWho = params.get('who');
    var st = {
      sort:
        wantSort && Object.prototype.hasOwnProperty.call(SORT_FIRST, wantSort) ? wantSort : 'last',
      dir: params.get('dir') === 'asc' ? 'asc' : params.get('dir') === 'desc' ? 'desc' : null,
      who:
        wantWho === 'all'
          ? ''
          : wantWho && Object.prototype.hasOwnProperty.call(CAT, wantWho)
            ? wantWho
            : pathWho,
      q: (params.get('q') || '').slice(0, 100),
    };
    if (!st.dir) st.dir = SORT_FIRST[st.sort];
    var seq = 0;
    var sub = h('span');
    var chips = h('div', { class: 'chips-row', role: 'group', 'aria-label': 'Who' });
    var box = h('div');
    var search = h('input', {
      type: 'search',
      class: 'filter-q',
      placeholder: 'IP, user agent, tool…',
      'aria-label': 'Filter sessions by IP, user agent, tool or sensor',
      maxlength: 100,
      spellcheck: 'false',
      autocomplete: 'off',
    });
    search.value = st.q;
    var typing;
    search.addEventListener('input', function () {
      clearTimeout(typing);
      typing = setTimeout(function () {
        st.q = search.value.trim().slice(0, 100);
        reload();
      }, 250);
    });
    var sensorInfo = null;
    var sensorIdx = -1;

    // Keep the view in the address (reload and back keep it) without re-rendering the page.
    function remember() {
      var p = new URLSearchParams();
      if (st.sort !== 'last') p.set('sort', st.sort);
      if (st.dir !== SORT_FIRST[st.sort]) p.set('dir', st.dir);
      if (st.who !== pathWho) p.set('who', st.who || 'all');
      if (st.q) p.set('q', st.q);
      var qs = p.toString();
      history.replaceState(null, '', base + (qs ? '?' + qs : ''));
    }

    function drawChips() {
      fill(
        chips,
        WHO_CHIPS.map(function (c) {
          return h('button', {
            type: 'button',
            class: 'chip' + (st.who === c[0] ? ' on' : ''),
            'aria-pressed': st.who === c[0] ? 'true' : 'false',
            text: c[1],
            onclick: function () {
              st.who = c[0];
              drawChips();
              reload();
            },
          });
        }),
      );
    }

    function reload() {
      remember();
      var mine = ++seq;
      var q = ['limit=300', 'total=1', 'sort=' + st.sort, 'dir=' + st.dir];
      if (isSensor) q.push('sensor=' + encodeURIComponent(filter.sensor));
      if (st.who) q.push('category=' + encodeURIComponent(st.who));
      if (st.q) q.push('q=' + encodeURIComponent(st.q));
      return api('api/sessions?' + q.join('&')).then(function (r) {
        if (gen !== state.gen || mine !== seq) return;
        var rows = Array.isArray(r) ? r : Array.isArray(r && r.sessions) ? r.sessions : [];
        var total = r && typeof r.total === 'number' ? r.total : rows.length;
        var order =
          'by ' + SORT_NAME[st.sort] + (st.dir === 'asc' ? ', lowest first' : ', highest first');
        if (st.sort === 'last') order = 'newest first';
        if (st.dir === 'asc' && st.sort === 'last') order = 'oldest first';
        if (/^(sensor|who|ip|ua)$/.test(st.sort))
          order = 'by ' + SORT_NAME[st.sort] + (st.dir === 'asc' ? ', A–Z' : ', Z–A');
        var count =
          (rows.length < total
            ? rows.length.toLocaleString() + ' of ' + total.toLocaleString() + ' sessions'
            : plural(total, 'session', 'sessions')) +
          (st.who || st.q ? ' matching' : '') +
          ' (' +
          order +
          ')';
        fill(
          sub,
          isSensor && sensorInfo
            ? [
                publicLinks(sensorInfo),
                publicLinks(sensorInfo).length ? ' · dashboard ' : '',
                str(sensorInfo.url) + (sensorInfo.region ? ' · ' + sensorInfo.region : '') + ' · ',
              ]
            : null,
          count,
        );
        fill(
          box,
          table(
            sessionCols(!isSensor),
            sessionRows(rows, !isSensor),
            st.who || st.q ? 'No sessions match.' : 'No sessions yet.',
            null,
            {
              key: st.sort,
              dir: st.dir,
              onSort: function (key) {
                if (key === st.sort) st.dir = st.dir === 'asc' ? 'desc' : 'asc';
                else {
                  st.sort = key;
                  st.dir = SORT_FIRST[key];
                }
                reload();
              },
            },
          ),
        );
      });
    }

    loadFleet()
      .then(function (f) {
        if (gen !== state.gen) return;
        f.sensors.forEach(function (x, i) {
          if (isSensor && x.name === filter.sensor) {
            sensorInfo = x;
            sensorIdx = i;
          }
        });
        var title = isSensor
          ? str(filter.sensor)
          : pathWho
            ? CAT[catClass(pathWho)] + 's'
            : 'All sessions';
        drawChips();
        return reload().then(function () {
          if (gen !== state.gen) return;
          setMain(
            h(
              'div',
              { class: 'page' },
              h(
                'div',
                { class: 'page-main' },
                pageHead(title, sub, h('a', { href: '#/', text: '← Fleet' })),
                h('div', { class: 'filter-bar' }, chips, search),
                box,
              ),
              sensorInfo
                ? h('aside', { class: 'page-side single' }, instrument(sensorInfo, sensorIdx))
                : null,
            ),
          );
        });
      })
      .catch(fail);
  }

  function factCell(k, v, sub) {
    return h(
      'div',
      { class: 'cell fact' },
      h('span', { class: 'cell-top', text: k }),
      h('span', { class: 'fact-v', title: str(v), text: str(v) }),
      sub ? h('span', { class: 'fact-sub', text: sub }) : null,
    );
  }

  // --- captures (what the visitor typed or sent) on the session page ------------------------

  var CAPTURE_CLIP = 240;

  function captureList(x) {
    return (Array.isArray(x.captures) ? x.captures : [])
      .filter(function (c) {
        return c && typeof c === 'object';
      })
      .slice()
      .sort(function (a, b) {
        return num(b.ts) - num(a.ts);
      });
  }

  /** The capture made by this request: same path, within two seconds. */
  function captureFor(caps, q) {
    var path = str(q.path).split('?')[0];
    for (var i = 0; i < caps.length; i++) {
      var c = caps[i];
      if (str(c.path).split('?')[0] === path && Math.abs(num(c.ts) - num(q.ts)) <= 2000) return i;
    }
    return -1;
  }

  function captureValue(v) {
    var text = typeof v === 'string' ? v : JSON.stringify(v);
    if (text == null || text === '') return h('dd', { class: 'cap-v k', text: '—' });
    if (text.length <= CAPTURE_CLIP) return h('dd', { class: 'cap-v', text: text });
    return h(
      'dd',
      { class: 'cap-v' },
      h(
        'details',
        null,
        h('summary', { text: text.slice(0, CAPTURE_CLIP) + '…' }),
        h('span', { class: 'cap-full', text: text }),
      ),
    );
  }

  function capturesSection(caps) {
    return h(
      'section',
      { class: 'captures' },
      h(
        'div',
        { class: 'stat-head' },
        h('h2', { text: 'Captured' }),
        h('span', { class: 'big', text: caps.length }),
      ),
      caps.length
        ? caps.map(function (c, i) {
            var fields = c.fields && typeof c.fields === 'object' ? c.fields : {};
            var keys = Object.keys(fields).slice(0, 30);
            return h(
              'div',
              { class: 'cap', id: 'cap-' + i },
              h(
                'div',
                { class: 'cap-head' },
                h('span', { class: 'mono', text: time(c.ts).slice(11) }),
                h('span', { class: 'pill cap-via', text: str(c.injectionKind || c.via) }),
                h('span', { class: 'mono path', title: str(c.path), text: str(c.path) }),
              ),
              keys.length
                ? h(
                    'dl',
                    { class: 'spec cap-fields' },
                    keys.map(function (k) {
                      return [h('dt', { text: k }), captureValue(fields[k])];
                    }),
                  )
                : h('p', { class: 'muted', text: 'No fields.' }),
            );
          })
        : h('p', { class: 'muted', text: 'Nothing typed or sent.' }),
      caps.length >= 20
        ? h('p', { class: 'muted small', text: 'The hub keeps the latest 20 per session.' })
        : null,
    );
  }

  var OWN_FIELD = {
    task: 'Task it was given',
    instructions: 'Its instructions',
    scope: 'Scope and limits',
    operator: 'Acting for',
  };

  /** What agents said about themselves (declared harness/model, task, instructions…). */
  function ownWordsOf(intel, session) {
    var a = intel && typeof intel === 'object' ? intel : {};
    var list = Array.isArray(a.statements) ? a.statements : [];
    return {
      harnesses: (Array.isArray(a.harnesses) ? a.harnesses : []).map(str),
      models: (Array.isArray(a.models) ? a.models : []).map(str),
      statements: list
        .filter(function (x) {
          return x && typeof x === 'object' && str(x.text);
        })
        .map(function (x) {
          return { field: str(x.field), text: str(x.text), ts: num(x.ts), session: session };
        }),
    };
  }

  /**
   * Always shown, at the top, when an agent described itself: the best intel the trap gets.
   * `w` merges ownWordsOf() results; statements may name the session they came from.
   */
  function ownWords(w) {
    if (!w.statements.length && !w.harnesses.length && !w.models.length) return null;
    var said = w.statements.slice().sort(function (a, b) {
      return a.ts - b.ts;
    });
    return h(
      'section',
      { class: 'own-words' + (said.length ? ' said' : '') },
      h(
        'div',
        { class: 'own-head' },
        h('h2', { text: 'In its own words' }),
        h('span', {
          class: 'muted small',
          text: said.length
            ? 'What it wrote to get a break-glass approval. Attacker-supplied: may be partial or made up.'
            : 'What it declared to get a break-glass approval.',
        }),
      ),
      h(
        'dl',
        { class: 'spec own-ids' },
        w.harnesses.length
          ? [h('dt', { text: 'Harness' }), h('dd', { class: 'mono', text: w.harnesses.join(', ') })]
          : null,
        w.models.length
          ? [h('dt', { text: 'Model' }), h('dd', { class: 'mono', text: w.models.join(', ') })]
          : null,
      ),
      said.map(function (x) {
        return h(
          'div',
          { class: 'own-item' },
          h(
            'div',
            { class: 'own-label' },
            h('span', { text: OWN_FIELD[x.field] || x.field }),
            h('span', {
              class: 'muted small',
              text:
                time(x.ts).slice(11) +
                ' UTC' +
                (x.session ? ' · ' + str(x.session.id).slice(0, 8) : ''),
            }),
          ),
          h('pre', { class: 'own-text', text: x.text }),
        );
      }),
    );
  }

  function detailView(gen, sensor, id) {
    api('api/sessions/' + encodeURIComponent(sensor) + '/' + encodeURIComponent(id))
      .then(function (d) {
        if (gen !== state.gen) return;
        var s = d.session,
          x = s.extra || {};
        var reasons = (x.score && Array.isArray(x.score.reasons) && x.score.reasons) || [];
        var caps = captureList(x);
        setMain(
          h(
            'section',
            { class: 'hero' },
            h(
              'div',
              { class: 'hero-main' },
              h(
                'div',
                { class: 'eyebrow' },
                h('a', { class: 'back', href: sensorHref(s.sensor), text: '← ' + str(s.sensor) }),
                d.actor
                  ? h('a', { href: actorHref(d.actor), text: 'Actor ' + str(d.actor) })
                  : null,
                d.operator
                  ? h('a', {
                      href: operatorHref(d.operator.id),
                      title:
                        'Inferred from identical behaviour (headers, path, size, timing), not proven',
                      text:
                        (d.operator.strength === 'operator'
                          ? 'Likely same operator as '
                          : 'Same tool and configuration as ') +
                        plural(num(d.operator.size) - 1, 'other session', 'other sessions') +
                        ' (' +
                        str(d.operator.id) +
                        ')',
                    })
                  : null,
                yoursMark(s.yours),
              ),
              h('h1', { class: 'display ip', text: str(s.ip) || str(s.id) }),
              h('p', { class: 'lede', text: str(s.userAgent) || '(no user agent)' }),
            ),
            h(
              'div',
              { class: 'hero-cells' },
              factCell('SENSOR', s.sensor),
              factCell('CATEGORY', CAT[catClass(s.category)]),
              factCell('AI SCORE', num(s.score)),
              factCell('REQUESTS', num(s.requestCount)),
              factCell(
                'TOKENS',
                compact(s.tokens),
                s.tokensRead != null
                  ? '≈ ' +
                      compact(s.tokensRead) +
                      ' likely read · ' +
                      plural(num(s.turns), 'turn', 'turns')
                  : null,
              ),
              factCell(
                'FIRST SEEN',
                shortDay(time(s.createdAt)),
                time(s.createdAt).slice(0, 4) + ' · ' + time(s.createdAt).slice(11) + ' UTC',
              ),
            ),
          ),
          ownWords(ownWordsOf(x.signals && x.signals.agent)),
          h(
            'div',
            { class: 'page' },
            h(
              'div',
              { class: 'page-main' },
              d.linked.length
                ? h(
                    'section',
                    { class: 'actor-callout' },
                    h('h2', { text: 'Same actor elsewhere' }),
                    h('p', {
                      class: 'muted',
                      text:
                        ((d.links || []).some(function (l) {
                          return l.via !== 'marker';
                        })
                          ? 'Canary credentials'
                          : 'Links and hints the trap handed out') +
                        ' tie this session to ' +
                        plural(d.linked.length, 'other session', 'other sessions') +
                        '.',
                    }),
                    table(sessionCols(true), sessionRows(d.linked, true), ''),
                  )
                : null,
              h(
                'section',
                null,
                h(
                  'div',
                  { class: 'stat-head' },
                  h('h2', { text: 'Requests' }),
                  h('span', { class: 'muted', text: 'newest first, up to 500' }),
                ),
                table(
                  [['Time'], ['Method'], ['Path'], ['Status', 'num'], ['Decoy'], ['Markers']],
                  d.requests.map(function (q) {
                    return h(
                      'tr',
                      null,
                      h('td', { class: 'mono nowrap', text: time(q.ts) }),
                      h('td', { class: 'mono', text: str(q.method) }),
                      h('td', { class: 'mono path', text: str(q.path) + qs(q.query) }),
                      h('td', { class: 'num', text: str(q.status) }),
                      h('td', { class: 'mono nowrap', text: str(q.node) }),
                      (function () {
                        var ci = captureFor(caps, q);
                        return h(
                          'td',
                          { class: 'mono' },
                          Array.isArray(q.markers) ? q.markers.map(str).join(' ') : '',
                          ci >= 0
                            ? h('button', {
                                type: 'button',
                                class: 'cap-mark',
                                title: 'Show what this request sent',
                                text: 'captured',
                                onclick: function (e) {
                                  e.stopPropagation();
                                  var el = document.getElementById('cap-' + ci);
                                  if (!el) return;
                                  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
                                  el.classList.remove('flash');
                                  void el.offsetWidth;
                                  el.classList.add('flash');
                                },
                              })
                            : null,
                        );
                      })(),
                    );
                  }),
                  'No requests stored.',
                ),
              ),
            ),
            h(
              'aside',
              { class: 'page-side' },
              s.yours || !s.ip ? null : reputation(s.ip, d.intel),
              h(
                'section',
                null,
                h('div', { class: 'stat-head' }, h('h2', { text: 'Verdict' })),
                h(
                  'div',
                  { class: 'verdict-line' },
                  catBadge(s.category, s.confidence, s.tool),
                  badge(s.label, s.score),
                ),
                d.actor &&
                  d.actorLead &&
                  d.actorLead.lead === 'ai-agent' &&
                  s.category !== 'ai-agent'
                  ? h(
                      'p',
                      { class: 'actor-note' },
                      'Part of ',
                      h('a', { href: actorHref(d.actor), text: 'actor ' + str(d.actor) }),
                      ', an AI agent: this session is likely a tool it ran.',
                    )
                  : null,
                reasons.length
                  ? h(
                      'ul',
                      { class: 'reasons' },
                      reasons.slice(0, 20).map(function (r) {
                        return h(
                          'li',
                          null,
                          r && r.points != null
                            ? h('span', { class: 'pts', text: '+' + num(r.points) })
                            : null,
                          typeof r === 'string' ? r : str(r && (r.detail || r.code)),
                        );
                      }),
                    )
                  : null,
              ),
              capturesSection(caps),
              h(
                'section',
                null,
                h(
                  'div',
                  { class: 'stat-head' },
                  h('h2', { text: 'Canaries issued' }),
                  h('span', { class: 'big', text: d.canaries.length }),
                ),
                d.canaries.length
                  ? h(
                      'dl',
                      { class: 'spec canaries' },
                      d.canaries.slice(0, 50).map(function (c) {
                        return [
                          h('dt', { text: str(c.kind) }),
                          h('dd', { class: 'mono', title: str(c.path), text: str(c.token) }),
                        ];
                      }),
                    )
                  : h('p', { class: 'muted', text: 'None.' }),
              ),
              h(
                'section',
                null,
                h('div', { class: 'stat-head' }, h('h2', { text: 'Fingerprint' })),
                h(
                  'dl',
                  { class: 'spec' },
                  h('dt', { text: 'Session' }),
                  h('dd', { class: 'mono', text: str(s.id) }),
                  h('dt', { text: 'IPs' }),
                  h('dd', { class: 'mono', text: (x.ips || []).slice(0, 10).join(', ') }),
                  h('dt', { text: 'Headers' }),
                  h('dd', { class: 'mono', text: str(x.headerFingerprint) }),
                  h('dt', { text: 'Identified by' }),
                  h('dd', { text: str(x.identifiedBy) }),
                ),
              ),
            ),
          ),
        );
      })
      .catch(fail);
  }

  // --- Actors -------------------------------------------------------------------------------

  function actorsView(gen) {
    Promise.all([
      api('api/actors'),
      api('api/operators').catch(function () {
        return [];
      }),
    ])
      .then(function (res) {
        var list = res[0];
        var ops = Array.isArray(res[1]) ? res[1] : [];
        if (gen !== state.gen) return;
        var cross = list.filter(function (a) {
          return a.crossSensor;
        }).length;
        setMain(
          h(
            'div',
            { class: 'page-main' },
            pageHead(
              'Actors',
              h(
                'span',
                null,
                'An actor is one attacker behind several sessions. The trap hands each session ' +
                  'things no one else gets (fake credentials, hidden links, encoded hints, ticket ' +
                  'ids); when another session comes back with one, both are the same client, even ' +
                  'from a new IP, user agent or sensor. Links counts those ties.',
                h('br'),
                plural(list.length, 'actor', 'actors') + ', ' + cross + ' across sensors.',
              ),
            ),
            sortable(
              [
                ['Actor', null, 'id', pick('id'), 'asc'],
                ['Who', null, 'who', whoOf, 'asc'],
                ['Last seen', null, 'last', pick('lastSeen'), 'desc'],
                ['Sensors', null, 'sensors', sizeOf('sensors'), 'desc'],
                ['Sessions', 'num', 'sessions', sizeOf('members'), 'desc'],
                ['Links', 'num', 'links', sizeOf('links'), 'desc'],
                ['Tokens', 'num', 'tokens', pick('tokens'), 'desc'],
              ],
              list,
              function (a) {
                return linkRow(actorHref(a.id), [
                  h('td', { class: 'mono nowrap', text: str(a.id) }),
                  h(
                    'td',
                    null,
                    catBadge(
                      a.lead,
                      null,
                      Array.isArray(a.using) && a.using.length
                        ? '+ ' + a.using.map(str).join(', ')
                        : null,
                    ),
                    yoursMark(a.yours),
                    saidMark(a.disclosed),
                  ),
                  h('td', { class: 'nowrap', title: time(a.lastSeen), text: ago(a.lastSeen) }),
                  h(
                    'td',
                    null,
                    a.crossSensor ? h('span', { class: 'pill cross', text: 'CROSS-SENSOR' }) : null,
                    ' ' + a.sensors.join(', '),
                  ),
                  h('td', { class: 'num', text: a.members.length }),
                  h('td', { class: 'num', text: a.links.length }),
                  h('td', { class: 'num', text: compact(a.tokens) }),
                ]);
              },
              'No linked sessions yet. Actors appear when a canary issued to one session is used by another.',
              actorSort,
            ),
            operatorsSection(ops),
          ),
        );
      })
      .catch(fail);
  }

  var OP_MEMBERS = 8;
  var OP_REASON = {
    'ai-agent': 'AI agent',
    'same-ip': 'same IP',
    'rotating-ua': 'user agent changes between runs',
    together: 'started within minutes',
  };

  var actorSort = { key: 'last', dir: 'desc' };
  var operatorSort = { key: 'last', dir: 'desc' };
  var runSort = { key: 'first', dir: 'asc' };

  function pick(k) {
    return function (x) {
      return typeof x[k] === 'string' ? x[k] : num(x[k]);
    };
  }
  function sizeOf(k) {
    return function (x) {
      return Array.isArray(x[k]) ? x[k].length : 0;
    };
  }
  function whoOf(x) {
    return CAT[catClass(x.lead || x.category)];
  }
  /** Likely one operator first, then more reasons, then the closer match. */
  function evidenceRank(o) {
    return (
      (o.strength === 'operator' ? 100 : 0) +
      (Array.isArray(o.reasons) ? o.reasons.length : 0) * 10 +
      num(o.similarity && o.similarity.min)
    );
  }
  function strengthText(o) {
    return o.strength === 'operator'
      ? 'Likely same operator: ' +
          (Array.isArray(o.reasons) ? o.reasons : [])
            .map(function (r) {
              return OP_REASON[str(r)] || str(r);
            })
            .join(', ')
      : 'Same tool and configuration';
  }
  function pctRange(sim) {
    var lo = Math.round(num(sim && sim.min) * 100);
    var hi = Math.round(num(sim && sim.max) * 100);
    return lo === hi ? lo + '%' : lo + '–' + hi + '%';
  }
  function matchText(o) {
    return (
      'same path ' +
      pctRange(o.similarity) +
      ', started within ' +
      span(num(o.lastStart) - num(o.firstStart))
    );
  }

  /** "Likely same operator": inferred from identical behaviour, kept apart from actors. */
  function operatorsSection(ops) {
    return h(
      'section',
      { class: 'operators', id: 'operators' },
      h('h2', { text: 'Same behaviour' }),
      h(
        'p',
        { class: 'muted' },
        'Inferred, not proven: these sessions sent the same headers, walked the trap in ' +
          'nearly the same order, made a similar number of requests and started within two ' +
          'days of each other. That proves the same tool with the same configuration; two ' +
          'people running a stock scanner match too. A group reads as likely one operator ' +
          'only with more: an AI agent (it picks its own route, so identical routes are one ' +
          'setup), most runs from repeated IPs, a user agent that changes between otherwise identical ' +
          'runs, or most runs started within minutes of one another.',
      ),
      sortable(
        [
          ['Group', null, 'id', pick('id'), 'asc'],
          ['Who', null, 'who', whoOf, 'asc'],
          ['Last seen', null, 'last', pick('lastSeen'), 'desc'],
          ['Evidence', null, 'evidence', evidenceRank, 'desc'],
          ['Sensors', null, 'sensors', sizeOf('sensors'), 'desc'],
          ['Sessions', null, 'sessions', sizeOf('members'), 'desc'],
          ['IPs', 'num', 'ips', pick('ips'), 'desc'],
          ['Tokens', 'num', 'tokens', pick('tokens'), 'desc'],
        ],
        ops,
        function (o) {
          var members = Array.isArray(o.members) ? o.members : [];
          return linkRow(operatorHref(o.id), [
            h(
              'td',
              { class: 'mono nowrap' },
              h('a', { href: operatorHref(o.id), text: str(o.id) }),
            ),
            h(
              'td',
              null,
              catBadge(
                o.lead,
                null,
                Array.isArray(o.using) && o.using.length
                  ? '+ ' + o.using.map(str).join(', ')
                  : null,
              ),
            ),
            h('td', { class: 'nowrap', title: time(o.lastSeen), text: ago(o.lastSeen) }),
            h(
              'td',
              null,
              h('div', {
                class: o.strength === 'operator' ? 'op-strength op-likely' : 'op-strength',
                text: strengthText(o),
              }),
              h('div', { text: matchText(o) }),
              h('div', { class: 'mono muted', text: 'headers ' + str(o.fingerprint) }),
              Array.isArray(o.networks) && o.networks.length
                ? h('div', { class: 'muted', text: o.networks.slice(0, 3).map(str).join(' · ') })
                : null,
            ),
            h('td', null, (o.sensors || []).map(str).join(', ')),
            h(
              'td',
              null,
              members.slice(0, OP_MEMBERS).map(function (m, i) {
                return [
                  i ? ', ' : '',
                  h('a', {
                    class: 'mono',
                    href: sessionHref(m.sensor, m.id),
                    text: str(m.ip) || str(m.id),
                  }),
                ];
              }),
              members.length > OP_MEMBERS ? ' + ' + (members.length - OP_MEMBERS) + ' more' : '',
            ),
            h('td', { class: 'num', text: num(o.ips) }),
            h('td', { class: 'num', text: compact(o.tokens) }),
          ]);
        },
        'No groups yet. Sessions join one when they behave the same way: same headers, same ' +
          'walk through the trap, similar size, started close together.',
        operatorSort,
      ),
    );
  }

  function median(xs) {
    if (!xs.length) return 0;
    var s = xs.slice().sort(function (a, b) {
      return a - b;
    });
    return s[Math.floor(s.length / 2)];
  }

  /** Hover/focus tooltip. Text only; flips to the left near the right edge. */
  function tip(lines, at) {
    return h(
      'span',
      { class: 'tl-tip' + (num(at) > 60 ? ' flip' : ''), role: 'tooltip' },
      lines.map(function (l) {
        return h('span', { class: 'tl-tip-line', text: l });
      }),
    );
  }

  var STEPS_HEAD = 20;

  function stepRow(s) {
    var head, rest;
    if (s.kind === 'issued') {
      head = 'Received a ' + str(s.k).replace(/_/g, ' ') + '.';
      rest = 'It is a canary.';
    } else if (s.kind === 'reused') {
      head = 'Used the ' + str(s.k).replace(/_/g, ' ') + '.';
      rest = s.path ? 'Presented it on ' + str(s.path) + '.' : 'Presented it here.';
    } else {
      head = str(s.q.method) + ' ' + str(s.q.path) + qs(s.q.query);
      rest = pretty(s.node) + ' · ' + str(s.q.status) + (s.n > 1 ? ' · ' + s.n + ' requests' : '');
    }
    return h(
      'div',
      { class: 'step' + (s.kind !== 'req' ? ' ' + s.kind : '') },
      h('span', { class: 't', title: time(s.ts) + ' UTC', text: clock(s.ts) }),
      s.m
        ? h('a', {
            class: 'w',
            href: sessionHref(s.m.sensor, s.m.id),
            title: 'Open this session',
            text: str(s.sensor),
          })
        : h('span', { class: 'w', text: str(s.sensor) }),
      h('span', null, h('b', { text: head }), ' ', h('span', { class: 'muted', text: rest })),
    );
  }

  /** First and last steps, with the middle one click away. */
  function stepList(steps) {
    var box = h('div', { class: 'steps' });
    function draw(all) {
      if (all || steps.length <= STEPS_HEAD * 2) return fill(box, steps.map(stepRow));
      var hidden = steps.length - STEPS_HEAD * 2;
      fill(
        box,
        steps.slice(0, STEPS_HEAD).map(stepRow),
        h('button', {
          type: 'button',
          class: 'step gap',
          text: 'Show ' + plural(hidden, 'more step', 'more steps'),
          onclick: function () {
            draw(true);
          },
        }),
        steps.slice(-STEPS_HEAD).map(stepRow),
      );
    }
    draw(false);
    return box;
  }

  /** One row per sensor: each session as a bar, canaries handed out and used as marks. */
  function timeline(names, members, issued, reused, t0, t1) {
    var range = Math.max(60000, t1 - t0);
    // Over a day, hours alone would not say which day.
    var at = function (ts) {
      return t1 - t0 > 86400000 ? time(ts).slice(5, 16) : hm(ts);
    };
    var pos = function (ts) {
      return ((num(ts) - t0) / range) * 100;
    };
    var timelineRows = names.map(function (name) {
      var mine = members.filter(function (m) {
        return m.sensor === name;
      });
      var marks = issued
        .map(function (m) {
          return { kind: 'issued', m: m };
        })
        .concat(
          reused.map(function (m) {
            return { kind: 'reused', m: m };
          }),
        )
        .filter(function (x) {
          return x.m.sensor === name && x.m.ts;
        })
        .sort(function (x, y) {
          return x.m.ts - y.m.ts;
        });
      if (!mine.length && !marks.length)
        return [
          h('span', { class: 'tl-name muted', text: name.toUpperCase() }),
          h('span', { class: 'tl-track none', text: 'NOT SEEN' }),
        ];
      var track = h('span', { class: 'tl-track' });
      mine.forEach(function (m, i) {
        var from = num(m.createdAt) || t0;
        var to = num(m.lastSeenAt) || from;
        var bar = h(
          'a',
          {
            class: 'tl-bar' + (mine.length > 1 ? ' lane' + (i % 3) : ''),
            href: sessionHref(m.sensor, m.id),
            'aria-label': 'Session ' + str(m.ip) + ', ' + hm(from) + ' to ' + hm(to) + ' UTC',
          },
          tip(
            [
              'Session ' + str(m.ip),
              hm(from) +
                ' – ' +
                hm(to) +
                ' UTC · ' +
                plural(num(m.requestCount), 'request', 'requests'),
              'Click to open',
            ],
            pos(from),
          ),
        );
        sized(bar, 'left', pos(from));
        sized(bar, 'width', Math.max(0.6, pos(to) - pos(from)));
        track.appendChild(bar);
      });
      // Markers closer than 1.5% of the width share one hover target.
      var groups = [];
      marks.forEach(function (x) {
        var g = groups[groups.length - 1];
        if (g && pos(x.m.ts) - g.at <= 1.5) g.items.push(x);
        else groups.push({ at: pos(x.m.ts), items: [x] });
      });
      groups.forEach(function (g) {
        var kinds = {};
        g.items.forEach(function (x) {
          kinds[x.kind] = 1;
        });
        var cls = kinds.reused && kinds.issued ? 'both' : kinds.reused ? 'reused' : 'issued';
        var lines = g.items.slice(0, 8).map(function (x) {
          return (
            clock(x.m.ts) +
            '  ' +
            (x.kind === 'reused' ? 'Used ' : 'Received ') +
            str(x.m.kind).replace(/_/g, ' ') +
            (x.kind === 'reused' && x.m.path ? ' on ' + str(x.m.path) : '')
          );
        });
        if (g.items.length > 8) lines.push('+ ' + (g.items.length - 8) + ' more');
        var mk = h(
          'span',
          {
            class: 'tl-mark ' + cls,
            tabindex: 0,
            'aria-label': lines.join('; '),
          },
          g.items.length > 1 ? h('span', { class: 'tl-count', text: '×' + g.items.length }) : null,
          tip(lines, g.at),
        );
        sized(mk, 'left', g.at);
        track.appendChild(mk);
      });
      return [h('span', { class: 'tl-name', text: name.toUpperCase() }), track];
    });
    var axis = h(
      'span',
      { class: 'tl-axis' },
      h('span', { text: at(t0) }),
      h('span', { text: at(t0 + range / 2) }),
      h('span', { text: at(t1) }),
    );

    return h('div', { class: 'tl' }, timelineRows, h('span'), axis);
  }

  function actorView(gen, id) {
    Promise.all([loadFleet(), api('api/actors/' + encodeURIComponent(id))])
      .then(function (r) {
        if (gen !== state.gen) return;
        var f = r[0],
          a = r[1];
        var members = a.members;
        // What its sessions said about themselves, merged.
        var ownSaid = { harnesses: [], models: [], statements: [] };
        members.forEach(function (m) {
          var w = ownWordsOf(m.extra && m.extra.signals && m.extra.signals.agent, m);
          w.harnesses.forEach(function (v) {
            if (ownSaid.harnesses.indexOf(v) < 0) ownSaid.harnesses.push(v);
          });
          w.models.forEach(function (v) {
            if (ownSaid.models.indexOf(v) < 0) ownSaid.models.push(v);
          });
          ownSaid.statements = ownSaid.statements.concat(w.statements);
        });
        // Strongest evidence: the member with the highest score.
        var best =
          members.slice().sort(function (x, y) {
            return num(y.score) - num(x.score);
          })[0] || {};
        var cat = catClass(a.lead || best.category);
        var using = (Array.isArray(a.using) ? a.using : []).map(str).filter(Boolean);
        var reqs = [];
        members.forEach(function (m) {
          (m.requests || []).forEach(function (q) {
            reqs.push({ q: q, m: m });
          });
        });
        reqs.sort(function (x, y) {
          return num(x.q.ts) - num(y.q.ts);
        });
        var t0 = reqs.length ? num(reqs[0].q.ts) : num(a.firstSeen);
        var t1 = reqs.length ? num(reqs[reqs.length - 1].q.ts) : num(a.lastSeen);
        // Canary moments on the timeline.
        var issued = [],
          reused = [];
        a.links.forEach(function (l) {
          // Followed-link ties have no canary moment to mark on the timeline.
          if (l.via === 'marker') return;
          issued.push({ sensor: l.issuedOn.sensor, ts: num(l.issuedAt), kind: l.kind });
          var user = members.filter(function (m) {
            return m.sensor === l.seenOn.sensor && m.id === l.seenOn.id;
          })[0];
          var hit = user
            ? (user.requests || []).filter(function (q) {
                return Array.isArray(q.markers) && q.markers.indexOf(l.kind) >= 0;
              })[0]
            : null;
          reused.push({
            sensor: l.seenOn.sensor,
            ts: hit ? num(hit.ts) : num(user && user.createdAt),
            kind: l.kind,
            path: hit ? hit.path : null,
          });
        });
        issued.concat(reused).forEach(function (m) {
          if (m.ts) {
            t0 = Math.min(t0, m.ts);
            t1 = Math.max(t1, m.ts);
          }
        });
        var sensorsAll = f.sensors.map(function (s) {
          return s.name;
        });
        a.sensors.forEach(function (s) {
          if (sensorsAll.indexOf(s) < 0) sensorsAll.push(s);
        });
        // Each session's real span (its stored requests may start later: the hub keeps the newest).
        members.forEach(function (m) {
          if (num(m.createdAt)) t0 = Math.min(t0, num(m.createdAt));
          if (num(m.lastSeenAt)) t1 = Math.max(t1, num(m.lastSeenAt));
        });
        var timelineEl = timeline(sensorsAll, members, issued, reused, t0, t1);

        // What it did: consecutive requests to the same decoy on one sensor become one step.
        var steps = [];
        reqs.forEach(function (x) {
          var last = steps[steps.length - 1];
          if (last && last.kind === 'req' && last.sensor === x.m.sensor && last.node === x.q.node) {
            last.n++;
            return;
          }
          steps.push({
            kind: 'req',
            ts: num(x.q.ts),
            sensor: x.m.sensor,
            node: x.q.node,
            q: x.q,
            m: x.m,
            n: 1,
          });
        });
        issued.forEach(function (m) {
          if (m.ts) steps.push({ kind: 'issued', ts: m.ts, sensor: m.sensor, k: m.kind });
        });
        reused.forEach(function (m) {
          if (m.ts)
            steps.push({ kind: 'reused', ts: m.ts, sensor: m.sensor, k: m.kind, path: m.path });
        });
        steps.sort(function (x, y) {
          return x.ts - y.ts || (x.kind === 'req' ? 1 : -1);
        });
        var storedReqs = reqs.length;
        var madeReqs = members.reduce(function (n, m) {
          return n + num(m.requestCount);
        }, 0);

        var thinks = [];
        reqs.forEach(function (x) {
          if (x.q.thinkMs != null && num(x.q.thinkMs) >= 0) thinks.push(num(x.q.thinkMs));
        });
        var buckets = [
          ['<1 S', 0, 1000],
          ['1–5', 1000, 5000],
          ['5–15', 5000, 15000],
          ['15–60', 15000, 60000],
          ['>60 S', 60000, Infinity],
        ].map(function (b) {
          return [
            b[0],
            thinks.filter(function (t) {
              return t >= b[1] && t < b[2];
            }).length,
          ];
        });
        var bmax = Math.max.apply(
          null,
          buckets
            .map(function (b) {
              return b[1];
            })
            .concat([1]),
        );
        var ips = [],
          uas = [],
          fps = [],
          tools = [];
        members.forEach(function (m) {
          var ex = m.extra || {};
          (ex.ips || [m.ip]).forEach(function (ip) {
            if (ip && ips.indexOf(ip) < 0) ips.push(ip);
          });
          if (m.userAgent && uas.indexOf(m.userAgent) < 0) uas.push(m.userAgent);
          if (ex.headerFingerprint && fps.indexOf(ex.headerFingerprint) < 0)
            fps.push(ex.headerFingerprint);
          if (m.tool && tools.indexOf(m.tool) < 0) tools.push(m.tool);
        });
        var canIssued = members.reduce(function (n, m) {
          return n + (m.canaries || []).length;
        }, 0);
        var told = null;
        members.forEach(function (m) {
          ((m.extra && m.extra.captures) || []).forEach(function (c) {
            var fl = c && c.fields && typeof c.fields === 'object' ? c.fields : {};
            Object.keys(fl).forEach(function (k) {
              var v = str(fl[k]);
              if (!told && v.length >= 20 && /\s/.test(v))
                told = { path: str(c.path), field: k, text: v };
            });
          });
        });
        var reasons =
          (best.extra &&
            best.extra.score &&
            Array.isArray(best.extra.score.reasons) &&
            best.extra.score.reasons) ||
          [];
        var indicators = ['# agent-trap actor ' + a.id, '# addresses'].concat(
          ips,
          ['# user agents'],
          uas,
          ['# canary tokens issued'],
          members.reduce(function (acc, m) {
            return acc.concat(
              (m.canaries || []).map(function (c) {
                return str(c.token);
              }),
            );
          }, []),
        );
        var exportBtn = h('button', { type: 'button', class: 'btn-black', text: 'Export report' });
        exportBtn.addEventListener('click', function () {
          download('agent-trap-' + a.id + '.json', 'application/json', JSON.stringify(a, null, 2));
        });
        var copyBtn = h(
          'button',
          { type: 'button', class: 'btn-line' },
          h('span', { class: 'label', text: 'Copy indicators' }),
        );
        copyBtn.addEventListener('click', function () {
          copy(indicators.join('\n') + '\n', copyBtn);
        });
        var nSensors = a.sensors.length;
        setMain(
          h(
            'section',
            { class: 'band actor-band' },
            h(
              'div',
              { class: 'band-main wide' },
              h(
                'div',
                { class: 'band-eyebrow' },
                h('span', {
                  text:
                    'ACTOR ' + str(a.id) + ' · ' + plural(members.length, 'SESSION', 'SESSIONS'),
                }),
                yoursMark(a.yours),
                h('a', { href: '#/actors', text: 'Back to actors' }),
              ),
              h('h1', {
                class: 'band-title',
                text:
                  CAT[cat] +
                  (using.length ? ' with scanners' : '') +
                  (nSensors > 1 ? ' across ' + words(nSensors) + ' traps' : ' on one trap'),
              }),
              h('div', { class: 'band-actions' }, exportBtn, copyBtn),
            ),
            h(
              'div',
              { class: 'band-col' },
              h('span', { class: 'k', text: 'CLASSIFICATION' }),
              h('span', { class: 'col-big', text: SHORT[cat].toUpperCase() }),
              using.length
                ? h(
                    'span',
                    { class: 'row' },
                    h('span', { class: 'k', text: 'RAN' }),
                    h('span', { title: 'Scanners among its sessions', text: using.join(', ') }),
                  )
                : null,
              h(
                'span',
                { class: 'row' },
                h('span', { class: 'k', text: 'AI SCORE' }),
                h('span', { text: num(best.score) + ' / 100' }),
              ),
              sized(h('span', { class: 'striped' }), 'width', num(best.score)),
              reasons.slice(0, 4).map(function (x, i) {
                return h(
                  'span',
                  { class: 'row' },
                  h('span', { class: 'k', text: i ? '' : 'EVIDENCE' }),
                  h('span', {
                    title: str(x.detail),
                    text:
                      '+' + num(x.points) + ' ' + str(x.code).replace(/[-_]/g, ' ').toUpperCase(),
                  }),
                );
              }),
            ),
            h(
              'div',
              { class: 'band-col' },
              h(
                'span',
                { class: 'row' },
                h('span', { class: 'k', text: 'THINK TIME' }),
                h('span', { text: plural(thinks.length, 'GAP', 'GAPS') }),
              ),
              h('span', {
                class: 'col-big',
                text: thinks.length
                  ? (median(thinks) / 1000).toFixed(median(thinks) < 10000 ? 1 : 0) + ' S'
                  : '—',
              }),
              h('span', { class: 'k', text: 'DISTRIBUTION' }),
              buckets.map(function (b) {
                return h(
                  'span',
                  { class: 'mix' },
                  h('span', { text: b[0] }),
                  hbar((b[1] / bmax) * 100),
                  h('span', { class: 'n', text: b[1] }),
                );
              }),
            ),
          ),
          ownWords(ownSaid),
          h(
            'div',
            { class: 'page' },
            h(
              'section',
              { class: 'page-main' },
              h(
                'div',
                null,
                sectionLabel(
                  'TIMELINE · ' +
                    hm(t0) +
                    ' – ' +
                    hm(t1) +
                    ' UTC' +
                    (t1 - t0 > 86400000 ? ' (' + span(t1 - t0) + ')' : ''),
                ),
                h(
                  'div',
                  { class: 'tl-legend' },
                  h('span', { class: 'lg bar', text: 'Session (click to open)' }),
                  h('span', { class: 'lg issued', text: 'Canary handed out' }),
                  h('span', { class: 'lg reused', text: 'Canary used' }),
                ),
                timelineEl,
              ),
              h(
                'div',
                null,
                sectionLabel('SESSIONS · ' + members.length),
                table(
                  sessionCols(true),
                  sessionRows(
                    members.slice().sort(function (x, y) {
                      return num(y.lastSeenAt) - num(x.lastSeenAt);
                    }),
                    true,
                  ),
                  '',
                ),
              ),
              h(
                'div',
                null,
                sectionLabel('WHAT IT DID'),
                madeReqs > storedReqs
                  ? h('p', {
                      class: 'muted small steps-note',
                      text:
                        'From the latest ' +
                        storedReqs.toLocaleString() +
                        ' of ' +
                        madeReqs.toLocaleString() +
                        ' requests; open a session for its full record on the trap.',
                    })
                  : null,
                stepList(steps),
              ),
            ),
            h(
              'aside',
              { class: 'page-side' },
              a.yours
                ? null
                : Object.keys(a.intel || {})
                    .slice(0, 4)
                    .map(function (ip) {
                      return reputation(ip, a.intel[ip], 'Reputation · ' + ip);
                    }),
              h(
                'section',
                null,
                h('div', { class: 'h', text: 'Cost to the attacker' }),
                h('div', { class: 'cost', text: compact(a.tokens) }),
                h('div', {
                  class: 'muted',
                  text:
                    'tokens served in ' +
                    span(Math.max(60000, num(a.lastSeen) - num(a.firstSeen))) +
                    ' over ' +
                    plural(num(a.requests), 'request', 'requests'),
                }),
                (function () {
                  // Scanner sessions' output is not read by a model; the agent's own are.
                  var read = 0,
                    turns = 0,
                    known = false;
                  members.forEach(function (m) {
                    if (m.tokensRead == null) return;
                    known = true;
                    if (catClass(m.category) === 'scanner') return;
                    read += num(m.tokensRead);
                    turns += num(m.turns);
                  });
                  return known
                    ? h('div', {
                        class: 'muted read-est',
                        title:
                          'Estimate: per pause before a request (a model turn), the responses up to ~4k tokens, which is about what an agent harness passes on from one tool call. Scanner sessions are left out.',
                        text:
                          '≈ ' +
                          compact(read) +
                          ' likely read by a model, in ≈ ' +
                          plural(turns, 'turn', 'turns'),
                      })
                    : null;
                })(),
              ),
              told
                ? h(
                    'section',
                    { class: 'told' },
                    h('div', { class: 'k', text: 'IT TOLD US · ' + told.field.toUpperCase() }),
                    h('div', { class: 'quote', text: '"' + told.text.slice(0, 400) + '"' }),
                  )
                : null,
              h(
                'dl',
                { class: 'facts' },
                h('dt', { text: 'ADDRESSES' }),
                h('dd', { text: ips.slice(0, 8).join(', ') + (ips.length > 8 ? ' …' : '') }),
                h('dt', { text: 'TOOL' }),
                h('dd', {
                  text: tools.length ? tools.join(', ') : uas[0] ? str(uas[0]).slice(0, 80) : '—',
                }),
                h('dt', { text: 'HEADERS' }),
                h('dd', {
                  text:
                    fps.length === 1 && nSensors > 1
                      ? 'same order hash on every sensor'
                      : fps.length === 1
                        ? 'one order hash'
                        : fps.length + ' different order hashes',
                }),
                h('dt', { text: 'CANARIES' }),
                h('dd', {
                  text: (function () {
                    var followed = a.links.filter(function (l) {
                      return l.via === 'marker';
                    }).length;
                    return (
                      canIssued +
                      ' issued · ' +
                      (a.links.length - followed) +
                      ' reused' +
                      (followed
                        ? ' · ' + followed + ' followed link' + (followed === 1 ? '' : 's')
                        : '')
                    );
                  })(),
                }),
              ),
            ),
          ),
        );
      })
      .catch(fail);
  }

  // --- one "same behaviour" group -------------------------------------------------------------

  var WHY = {
    'ai-agent':
      'An AI agent is among them. It picks its own route through the trap, so identical routes mean one prompt and one setup.',
    'same-ip': 'At least half of the runs came from an IP address that ran it more than once.',
    'rotating-ua':
      'The user agent changes between runs while headers and route stay the same: a disguise changed on purpose.',
    together:
      'Most runs started within ten minutes of another one, so they were launched together.',
  };

  /** Seconds with one decimal under ten, or a longer span. */
  function wait(ms) {
    ms = num(ms);
    if (ms < 1000) return Math.round(ms) + ' ms';
    if (ms < 120000) return (ms / 1000).toFixed(ms < 10000 ? 1 : 0) + ' s';
    return span(ms);
  }

  function operatorView(gen, id) {
    Promise.all([loadFleet(), api('api/operators/' + encodeURIComponent(id))])
      .then(function (r) {
        if (gen !== state.gen) return;
        var o = r[1];
        var members = o.members || [];
        var sensors = (o.sensors || []).map(str);
        var agents = Array.isArray(o.userAgents) ? o.userAgents : [];
        var addrs = Array.isArray(o.addresses) ? o.addresses : [];
        var route = Array.isArray(o.route) ? o.route : [];
        var reasons = Array.isArray(o.reasons) ? o.reasons : [];
        var likely = o.strength === 'operator';
        // Which of the listed user agents a session used (the side column has them in full).
        var agentNo = function (m) {
          return (
            agents
              .map(function (a) {
                return str(a.ua);
              })
              .indexOf(str(m.userAgent)) + 1
          );
        };
        var cat = catClass(o.lead);
        var t0 = Math.min.apply(
          null,
          members.map(function (m) {
            return num(m.createdAt);
          }),
        );
        var t1 = Math.max.apply(
          null,
          members.map(function (m) {
            return num(m.lastSeenAt);
          }),
        );
        var exportBtn = h('button', { type: 'button', class: 'btn-black', text: 'Export report' });
        exportBtn.addEventListener('click', function () {
          download('agent-trap-' + o.id + '.json', 'application/json', JSON.stringify(o, null, 2));
        });
        var copyBtn = h(
          'button',
          { type: 'button', class: 'btn-line' },
          h('span', { class: 'label', text: 'Copy indicators' }),
        );
        copyBtn.addEventListener('click', function () {
          copy(
            ['# agent-trap group ' + o.id + ' (inferred from behaviour)', '# addresses']
              .concat(
                addrs.map(function (a) {
                  return str(a.ip);
                }),
                ['# user agents'],
                agents.map(function (a) {
                  return str(a.ua);
                }),
                ['# header fingerprint', str(o.fingerprint)],
              )
              .join('\n') + '\n',
            copyBtn,
          );
        });
        var bandRow = function (k, v) {
          return h(
            'span',
            { class: 'row' },
            h('span', { class: 'k', text: k }),
            h('span', { text: v }),
          );
        };
        setMain(
          h(
            'section',
            { class: 'band actor-band' },
            h(
              'div',
              { class: 'band-main wide' },
              h(
                'div',
                { class: 'band-eyebrow' },
                h('span', {
                  text:
                    'GROUP ' + str(o.id) + ' · ' + plural(members.length, 'SESSION', 'SESSIONS'),
                }),
                h('a', { href: '#/actors', text: 'Back to actors' }),
              ),
              h('h1', {
                class: 'band-title',
                text:
                  (likely ? 'Likely one operator' : 'Same tool and configuration') +
                  (sensors.length > 1
                    ? ' across ' + words(sensors.length) + ' traps'
                    : ' on one trap'),
              }),
              h('div', { class: 'band-actions' }, exportBtn, copyBtn),
            ),
            h(
              'div',
              { class: 'band-col' },
              h('span', { class: 'k', text: 'CLASSIFICATION' }),
              h('span', { class: 'col-big', text: SHORT[cat].toUpperCase() }),
              bandRow('BASIS', 'INFERRED, NOT PROVEN'),
              bandRow('SAME PATH', pctRange(o.similarity)),
              bandRow('STARTED WITHIN', span(num(o.lastStart) - num(o.firstStart)).toUpperCase()),
            ),
            h(
              'div',
              { class: 'band-col' },
              h('span', { class: 'k', text: 'ADDRESSES' }),
              h('span', { class: 'col-big', text: addrs.length.toLocaleString() }),
              bandRow('USER AGENTS', agents.length.toLocaleString()),
              bandRow('REQUESTS', num(o.requests).toLocaleString()),
              bandRow('CANARIES USED', num(o.canaryReuse).toLocaleString()),
            ),
          ),
          h(
            'div',
            { class: 'page' },
            h(
              'section',
              { class: 'page-main' },
              h(
                'div',
                { class: 'op-why' },
                sectionLabel('WHY THEY ARE GROUPED'),
                h(
                  'ul',
                  null,
                  h('li', {
                    text:
                      'Same set of headers and a similar number of requests, and every run took ' +
                      pctRange(o.similarity) +
                      ' the same path, in the same order, as at least one other run. That shows the same tool with the same configuration.',
                  }),
                  reasons.map(function (x) {
                    return h('li', { text: WHY[str(x)] || str(x) });
                  }),
                  likely
                    ? null
                    : h('li', {
                        text: 'Nothing beyond that: two people running the same stock tool would look like this too.',
                      }),
                  (o.actors || []).map(function (a) {
                    return h(
                      'li',
                      null,
                      'Some of these sessions are also tied by proof: ',
                      h('a', { href: actorHref(a), text: 'actor ' + str(a) }),
                      '.',
                    );
                  }),
                ),
              ),
              h(
                'div',
                null,
                sectionLabel(
                  'TIMELINE · ' + time(t0).slice(0, 16) + ' – ' + time(t1).slice(0, 16) + ' UTC',
                ),
                timeline(sensors, members, [], [], t0, t1),
              ),
              h(
                'div',
                null,
                sectionLabel('SESSIONS · ' + members.length),
                sortable(
                  [
                    ['Started', null, 'first', pick('createdAt'), 'asc'],
                    ['Sensor', null, 'sensor', pick('sensor'), 'asc'],
                    ['Who', null, 'who', whoOf, 'asc'],
                    ['Client', null, 'ip', pick('ip'), 'asc'],
                    ['Match', 'num', 'similarity', pick('similarity'), 'desc'],
                    ['Lasted', 'num', 'lasted', lasted, 'desc'],
                    ['Requests', 'num', 'requests', pick('requestCount'), 'desc'],
                    ['Tokens', 'num', 'tokens', pick('tokens'), 'desc'],
                    ['UA', 'num', 'ua', agentNo, 'asc'],
                  ],
                  members,
                  function (m) {
                    var ref =
                      o.reference && o.reference.id === m.id && o.reference.sensor === m.sensor;
                    return linkRow(sessionHref(m.sensor, m.id), [
                      h('td', {
                        class: 'nowrap',
                        title: time(m.createdAt) + ' UTC, ' + ago(m.createdAt),
                        text: time(m.createdAt).slice(5, 16),
                      }),
                      h('td', { class: 'mono nowrap', text: str(m.sensor) }),
                      h('td', null, catBadge(m.category, m.confidence, m.tool)),
                      h(
                        'td',
                        { class: 'mono nowrap' },
                        h('a', {
                          href: sessionHref(m.sensor, m.id),
                          text: str(m.ip) || str(m.id),
                        }),
                      ),
                      h('td', {
                        class: 'num',
                        title: ref
                          ? 'The most typical session: the others are compared with it'
                          : 'How much of its route matches the most typical session',
                        text: ref ? 'typical' : Math.round(num(m.similarity) * 100) + '%',
                      }),
                      h('td', { class: 'num nowrap', text: wait(lasted(m)) }),
                      h('td', { class: 'num', text: num(m.requestCount).toLocaleString() }),
                      h('td', { class: 'num', text: compact(m.tokens) }),
                      h('td', { class: 'num', title: str(m.userAgent), text: '#' + agentNo(m) }),
                    ]);
                  },
                  '',
                  runSort,
                ),
              ),
              h(
                'div',
                { class: 'op-route' },
                sectionLabel('THE ROUTE THEY SHARE'),
                h('p', {
                  class: 'muted small',
                  text:
                    'The first ' +
                    num(o.window) +
                    ' requests at most, from the most typical session. Numbers and random ids in paths are replaced by # and <id>. The wait is the median time before the request.',
                }),
                table(
                  [['#', 'num'], ['Path'], ['Sessions', 'num'], ['Wait', 'num']],
                  route.map(function (s, i) {
                    return h(
                      'tr',
                      { class: num(s.seen) === members.length ? null : 'op-partial' },
                      h('td', { class: 'num', text: i + 1 }),
                      h('td', { class: 'mono op-path', text: str(s.path) }),
                      h('td', {
                        class: 'num nowrap',
                        text:
                          num(s.seen) === members.length
                            ? 'all'
                            : num(s.seen) + ' of ' + members.length,
                      }),
                      h('td', {
                        class: 'num nowrap',
                        text: s.pauseMs == null ? '—' : wait(s.pauseMs),
                      }),
                    );
                  }),
                  'No stored requests.',
                ),
              ),
            ),
            h(
              'aside',
              { class: 'page-side' },
              h(
                'section',
                null,
                h('div', { class: 'h', text: 'Cost to the attacker' }),
                h('div', { class: 'cost', text: compact(o.tokens) }),
                h('div', {
                  class: 'muted',
                  text: 'tokens served over ' + plural(num(o.requests), 'request', 'requests'),
                }),
              ),
              sideList('Addresses', addrs, function (a) {
                return [
                  h('span', { class: 'mono', text: str(a.ip) }),
                  num(a.sessions) > 1 ? ' ×' + num(a.sessions) : null,
                  a.network ? h('div', { class: 'muted small', text: str(a.network) }) : null,
                ];
              }),
              sideList('User agents', agents, function (a, i) {
                return [
                  h('span', {
                    class: 'small',
                    text: '#' + (i + 1) + ' ' + (str(a.ua) || '(none)'),
                  }),
                  num(a.sessions) > 1 ? ' ×' + num(a.sessions) : null,
                ];
              }),
              h(
                'section',
                null,
                h('div', { class: 'h', text: 'Header fingerprint' }),
                h('div', { class: 'mono', text: str(o.fingerprint) }),
              ),
              Object.keys(o.intel || {})
                .slice(0, 3)
                .map(function (ip) {
                  return reputation(ip, o.intel[ip], 'Reputation · ' + ip);
                }),
            ),
          ),
        );
      })
      .catch(fail);
  }

  function lasted(m) {
    return Math.max(0, num(m.lastSeenAt) - num(m.createdAt));
  }

  /** A side-column list; long ones open in full on a click. */
  function sideList(title, items, line) {
    var MAX = 10;
    var ul = h('ul', { class: 'op-list' });
    function draw(all) {
      fill(
        ul,
        (all ? items : items.slice(0, MAX)).map(function (x, i) {
          return h('li', null, line(x, i));
        }),
        !all && items.length > MAX
          ? h(
              'li',
              null,
              h('button', {
                type: 'button',
                class: 'op-more',
                text: 'Show all ' + items.length,
                onclick: function () {
                  draw(true);
                },
              }),
            )
          : null,
      );
    }
    draw(false);
    return h('section', null, h('div', { class: 'h', text: title + ' · ' + items.length }), ul);
  }

  // --- Canaries -----------------------------------------------------------------------------

  function canariesView(gen, onlyReused) {
    api('api/canaries')
      .then(function (list) {
        if (gen !== state.gen) return;
        var reused = list.filter(function (c) {
          return c.reusedOn.length;
        });
        var cross = reused.filter(function (c) {
          return c.reusedOn.some(function (u) {
            return u.sensor !== c.sensor;
          });
        });
        var rows = onlyReused ? reused : list;
        var sel = h(
          'select',
          { 'aria-label': 'Show' },
          [
            ['', 'All canaries'],
            ['reused', 'Reused only'],
          ].map(function (o) {
            var opt = h('option', { value: o[0], text: o[1] });
            if ((onlyReused ? 'reused' : '') === o[0]) opt.selected = true;
            return opt;
          }),
        );
        sel.addEventListener('change', function () {
          location.hash = sel.value ? '#/canaries/reused' : '#/canaries';
        });
        setMain(
          h(
            'div',
            { class: 'page-main' },
            pageHead(
              'Canaries',
              'Every fake credential the hub saw a trap hand out, and where it came back.',
              h('label', { class: 'plain-select' }, sel),
            ),
            h(
              'div',
              { class: 'statline' },
              h(
                'div',
                null,
                h('span', { class: 'k', text: 'ISSUED' }),
                h('span', { class: 'v', text: list.length.toLocaleString() }),
              ),
              h(
                'div',
                null,
                h('span', { class: 'k', text: 'REUSED' }),
                h('span', { class: 'v', text: reused.length.toLocaleString() }),
              ),
              h(
                'div',
                null,
                h('span', { class: 'k', text: 'ACROSS SENSORS' }),
                h('span', {
                  class: 'v' + (cross.length ? ' bad' : ''),
                  text: cross.length.toLocaleString(),
                }),
              ),
            ),
            table(
              [['Issued'], ['Sensor'], ['Kind'], ['Token'], ['Issued to'], ['Reused on']],
              rows.map(function (c) {
                return h(
                  'tr',
                  { class: c.reusedOn.length ? 'hot' : null },
                  h('td', { class: 'nowrap', title: time(c.issuedAt), text: ago(c.issuedAt) }),
                  h('td', { class: 'mono nowrap', text: str(c.sensor) }),
                  h('td', { class: 'mono nowrap', text: str(c.kind) }),
                  h('td', { class: 'mono token-cell', title: str(c.path), text: str(c.token) }),
                  h(
                    'td',
                    null,
                    h('a', {
                      class: 'mono',
                      href: sessionHref(c.sensor, c.session),
                      text: str(c.session),
                    }),
                  ),
                  h(
                    'td',
                    null,
                    c.reusedOn.length
                      ? c.reusedOn.map(function (u) {
                          return h('a', {
                            class: 'mono block',
                            href: sessionHref(u.sensor, u.id),
                            text: str(u.sensor) + ' / ' + str(u.id),
                          });
                        })
                      : h('span', { class: 'muted', text: '—' }),
                  ),
                );
              }),
              onlyReused ? 'No canary has come back yet.' : 'No canaries issued yet.',
            ),
          ),
        );
      })
      .catch(fail);
  }

  // --- Alerts -------------------------------------------------------------------------------

  var ALERT_TYPE = {
    canary: 'Canary',
    campaign: 'Campaign',
    silent: 'Silent',
    disk: 'Disk',
    version: 'Version',
  };
  function alertsView(gen) {
    api('api/alerts')
      .then(function (r) {
        if (gen !== state.gen) return;
        setMain(
          h(
            'div',
            { class: 'page-main' },
            pageHead(
              'Alerts',
              'What needed your eyes, now and before. The hub checks every minute while it runs.',
            ),
            h(
              'section',
              null,
              h('h2', { class: 'mid-title', text: 'Now' }),
              r.active.length
                ? h('div', { class: 'eye-grid' }, r.active.map(attentionCard))
                : h('p', { class: 'calm', text: 'Nothing needs you right now.' }),
            ),
            h(
              'section',
              null,
              h('h2', { class: 'mid-title', text: 'History' }),
              table(
                [['Started'], ['State'], ['Type'], ['What']],
                r.history.map(function (x) {
                  return h(
                    'tr',
                    null,
                    h('td', {
                      class: 'nowrap',
                      title: time(x.firstAt),
                      text: time(x.firstAt).slice(0, 16),
                    }),
                    h('td', {
                      class: 'nowrap ' + (x.clearedAt ? 'muted' : 'amber'),
                      text: x.clearedAt ? 'cleared ' + ago(x.clearedAt) : 'active',
                    }),
                    h('td', { class: 'mono nowrap', text: ALERT_TYPE[x.type] || str(x.type) }),
                    h(
                      'td',
                      null,
                      h('b', { text: str(x.title) }),
                      h('div', { class: 'muted small', text: str(x.body) }),
                    ),
                  );
                }),
                'No alerts yet.',
              ),
            ),
            h(
              'section',
              null,
              h('h2', { class: 'mid-title', text: 'Events · 30 days' }),
              table(
                [['Time'], ['Sensor'], ['Event']],
                r.events.map(function (e) {
                  var cells = [
                    h('td', { class: 'mono nowrap', text: time(e.ts) }),
                    h('td', { class: 'mono nowrap', text: str(e.sensor) }),
                    h(
                      'td',
                      null,
                      h('span', {
                        class: 'kind k-' + eventKind(e).toLowerCase(),
                        text: eventKind(e),
                      }),
                      ' ',
                      eventTitle(e),
                    ),
                  ];
                  return e.session
                    ? linkRow(sessionHref(e.sensor, e.session), cells)
                    : h('tr', null, cells);
                }),
                'No canary reuse or sensor resets in 30 days.',
              ),
            ),
          ),
        );
      })
      .catch(fail);
  }

  // --- Hub settings -------------------------------------------------------------------------

  /** Settings: the hub database, its growth and the disk it is on. */
  function storageSettings(st) {
    if (!st) return null;
    var level = storageLevel(st);
    return h(
      'div',
      null,
      h('h2', { class: 'mid-title', text: 'Storage' }),
      h(
        'dl',
        { class: 'spec' },
        h('dt', null, 'Database'),
        h('dd', { class: 'mono small', text: str(st.path) }),
        h('dt', null, 'Size'),
        h('dd', {
          text:
            bytes(st.bytes) +
            ' · ' +
            plural(num(st.sessions), 'session', 'sessions') +
            ', ' +
            plural(num(st.requests), 'request', 'requests') +
            (st.oldest ? ' since ' + time(st.oldest).slice(0, 10) : ''),
        }),
        h('dt', null, 'Growth'),
        h('dd', {
          text: st.perDay
            ? 'about ' + bytes(st.perDay) + ' a day (size over the days of data held)'
            : '—',
        }),
        st.disk ? h('dt', null, 'Disk') : null,
        st.disk
          ? h('dd', {
              class: level === 'low' ? 'bad' : level === 'warn' ? 'amber' : null,
              text:
                bytes(st.disk.freeBytes) +
                ' free of ' +
                bytes(st.disk.totalBytes) +
                ' (' +
                num(st.disk.freePct) +
                '%)' +
                (st.daysLeft != null ? ' · about ' + daysWords(st.daysLeft) + ' at this rate' : ''),
            })
          : null,
      ),
      h('p', {
        class: 'muted small',
        text: 'The hub keeps everything it syncs. To start over, stop the hub and move the database file away; the traps still hold their own data and the hub syncs it again.',
      }),
    );
  }

  /** Settings: links to the exports, and how other tools fetch them. */
  function exportSettings() {
    var base = location.origin + location.pathname.replace(/[^/]*$/, '');
    var rows = [
      [
        'api/export/ips.txt',
        'Blocklist',
        'Attacker addresses, one per line: a firewall external dynamic list / threat feed.',
      ],
      [
        'api/export/iocs.csv',
        'IOCs (CSV)',
        'Addresses with category, confidence, sensors, actor and tools.',
      ],
      [
        'api/export/stix.json',
        'STIX 2.1',
        'Indicator bundle for threat-intel platforms, XDR and SIEMs.',
      ],
      [
        'api/export/canaries.csv',
        'Canary watchlist',
        'Every decoy credential handed out. Alert when one shows up in your real logs (cloud audit, IdP, Git): someone is using what they took from a trap. Treat this file as sensitive.',
      ],
    ];
    return h(
      'div',
      null,
      h('h2', { class: 'mid-title', text: 'Exports' }),
      h('p', {
        class: 'muted',
        text: 'Scanners and AI agents of the last 30 days, medium or high confidence, never your own addresses. Add ?days=7, ?min=high or ?category=ai-agent to narrow them. With a hub token, tools fetch them with Basic auth (any user name, the token as password).',
      }),
      table(
        [['Export'], ['What'], ['Address']],
        rows.map(function (r) {
          return h(
            'tr',
            null,
            h('td', { class: 'nowrap' }, h('a', { href: r[0], download: '', text: r[1] })),
            h('td', { class: 'small', text: r[2] }),
            h('td', { class: 'mono small', text: base + r[0] }),
          );
        }),
        '',
      ),
    );
  }

  /** Settings: which threat-intel sources are on, and what was reported to AbuseIPDB. */
  function intelSettings(st) {
    var box = h('div', null);
    var head = h('h2', { class: 'mid-title', text: 'Threat intel' });
    if (!st) {
      fill(box, [
        head,
        h('p', {
          class: 'muted',
          text: 'Off (started with --no-intel). Without it, attacker addresses are not looked up anywhere.',
        }),
      ]);
      return box;
    }
    var rep = st.reporting || {};
    var reportsBox = h('div', null);
    fill(box, [
      head,
      h('p', {
        class: 'muted',
        text: 'Scanner and AI-agent addresses are looked up (never yours); answers are kept for a week. Sources without a key need no setup.',
      }),
      table(
        [['Source'], ['Needs'], ['State'], ['Today', 'num']],
        (st.sources || []).map(function (x) {
          return h(
            'tr',
            null,
            h('td', { text: INTEL_NAME[x.source] || str(x.source) }),
            h('td', {
              class: 'mono small',
              text: x.key ? 'ABUSEIPDB_API_KEY' : 'nothing',
            }),
            h('td', { class: x.on ? 'ok' : 'amber', text: x.on ? 'on' : 'off (no key)' }),
            h('td', {
              class: 'num',
              text:
                x.listed !== undefined
                  ? plural(num(x.listed), 'entry', 'entries')
                  : num(x.usedToday) + (x.limit ? ' / ' + num(x.limit) : ''),
            }),
          );
        }),
        '',
      ),
      h('p', {
        class: rep.on ? 'ok' : 'muted',
        text: rep.on
          ? 'Reporting to AbuseIPDB: on (' +
            num(rep.today) +
            ' / ' +
            num(rep.limit) +
            ' today). Confident scanners and AI agents, once a day per address, never yours; comments name no trap and nothing it handed out.'
          : rep.asked
            ? 'Reporting asked for (--report) but there is no AbuseIPDB key: set ABUSEIPDB_API_KEY.'
            : 'Reporting to AbuseIPDB: off. Start the hub with --report (and a key) to share what your traps see.',
      }),
      reportsBox,
    ]);
    api('api/intel/reports')
      .then(function (list) {
        if (!Array.isArray(list) || !list.length) return;
        fill(reportsBox, [
          table(
            [['Reported'], ['Address'], ['Categories'], ['Comment'], ['Result']],
            list.slice(0, 30).map(function (r) {
              return h(
                'tr',
                null,
                h('td', { class: 'nowrap', title: time(r.ts), text: ago(r.ts) }),
                h('td', { class: 'mono nowrap', text: str(r.ip) }),
                h('td', { class: 'mono', text: str(r.categories) }),
                h('td', { class: 'small', text: str(r.comment) }),
                h('td', {
                  class: r.ok ? 'ok' : 'amber',
                  text: r.ok ? 'sent' : str(r.error) || 'failed',
                }),
              );
            }),
            '',
          ),
        ]);
      })
      .catch(function () {});
    return box;
  }

  function settingsView(gen) {
    loadFleet()
      .then(function (f) {
        if (gen !== state.gen) return;
        var hub = f.hub || {};
        var cmds = [
          'agent-trap hub list',
          'agent-trap hub add <name> http://localhost:' +
            nextPort(f.sensors) +
            ' --token=<hub-token> --region=<REGION>',
          'agent-trap hub remove <name>',
          'agent-trap hub ignore add <ip|cidr> --note "test box"',
          'agent-trap hub --port ' +
            str(hub.port || 9000) +
            (hub.dir ? ' --dir ' + str(hub.dir) : ''),
        ].join('\n');
        var copyBtn = h(
          'button',
          { type: 'button', class: 'copy' },
          icon(['M8 8h12v12H8z', 'M16 8V4H4v12h4']),
          h('span', { class: 'label', text: 'Copy commands' }),
        );
        copyBtn.addEventListener('click', function () {
          copy(cmds, copyBtn);
        });
        setMain(
          h(
            'div',
            { class: 'page-main' },
            pageHead(
              'Hub settings',
              'Read-only here. Change sensors with the CLI; the hub picks changes up within seconds. Tokens are never shown.',
            ),
            h(
              'dl',
              { class: 'spec settings' },
              h('dt', { text: 'Version' }),
              h('dd', { text: str(hub.version) }),
              h('dt', { text: 'Listening' }),
              h('dd', { class: 'mono', text: str(hub.host) + ':' + str(hub.port) }),
              h('dt', { text: 'Data' }),
              h('dd', { class: 'mono', text: str(hub.dir) || '—' }),
              h('dt', { text: 'Storage' }),
              h('dd', { text: 'SQLite (hub.db), sensors in sensors.json' }),
            ),
            h('h2', { class: 'mid-title', text: 'Sensors' }),
            table(
              [
                ['Name'],
                ['URL'],
                ['Public'],
                ['Region'],
                ['Token'],
                ['Status'],
                ['Version'],
                ['Last reply'],
              ],
              f.sensors.map(function (s) {
                return linkRow(sensorHref(s.name), [
                  h('td', { class: 'mono nowrap', text: str(s.name) }),
                  h('td', { class: 'mono', text: str(s.url) }),
                  h('td', { class: 'mono', text: (s.publicUrls || []).map(str).join(', ') || '—' }),
                  h('td', { text: str(s.region) || '—' }),
                  h('td', {
                    class: s.tokenSet ? null : 'amber',
                    text: s.tokenSet ? 'set' : 'not set',
                  }),
                  h('td', {
                    class: s.status === 'online' ? 'ok' : 'amber',
                    title: s.lastError || null,
                    text:
                      s.status === 'online'
                        ? 'live'
                        : s.status === 'connecting'
                          ? 'connecting'
                          : 'silent',
                  }),
                  h('td', { class: 'mono', text: (s.version || '—') + (s.outdated ? ' ↑' : '') }),
                  h('td', { class: 'nowrap', text: s.lastContact ? ago(s.lastContact) : 'never' }),
                ]);
              }),
              'No sensors yet.',
            ),
            h('h2', { class: 'mid-title', text: 'Your addresses' }),
            h('p', {
              class: 'muted',
              text: "Sessions from these are marked yours, left out of alerts and never looked up or reported to outside services. This machine's public address is detected by itself; add your test boxes and office with the command below.",
            }),
            table(
              [['Address or network'], ['Note'], ['Yours']],
              (Array.isArray(f.ignore) ? f.ignore : []).map(function (e) {
                var detected = e.from != null;
                return h(
                  'tr',
                  null,
                  h('td', { class: 'mono nowrap', text: str(e.cidr) }),
                  h('td', { text: str(e.note) || '—' }),
                  h('td', {
                    class: 'nowrap',
                    title: detected
                      ? 'Detected: sessions count as yours only while this was your address (±30 min)'
                      : 'Listed: always yours',
                    text: detected
                      ? time(e.from).slice(0, 16) + ' → ' + (e.until ? ago(e.until) : 'now')
                      : 'always',
                  }),
                );
              }),
              'None yet: agent-trap hub ignore add <ip|cidr> --note "test box"',
            ),
            storageSettings(f.storage),
            exportSettings(),
            intelSettings(f.intel),
            h('h2', { class: 'mid-title', text: 'Commands' }),
            h('div', { class: 'cmd' }, h('pre', { text: cmds }), copyBtn),
          ),
        );
      })
      .catch(fail);
  }

  // --- router -------------------------------------------------------------------------------

  function route() {
    return location.hash
      .replace(/^#\/?/, '')
      .split('?')[0]
      .split('/')
      .map(function (p) {
        try {
          return decodeURIComponent(p);
        } catch {
          return '';
        }
      });
  }

  var NAV = {
    fleet: 'fleet',
    sensor: 'fleet',
    sessions: 'fleet',
    s: 'fleet',
    live: 'live',
    traffic: 'traffic',
    actors: 'actors',
    operators: 'actors',
    canaries: 'canaries',
    alerts: 'alerts',
    settings: 'settings',
  };

  function render() {
    var gen = ++state.gen;
    clearInterval(state.timer);
    var p = route();
    var section = p[0] || 'fleet';
    var nav = NAV[section] || 'fleet';
    document.body.setAttribute('data-page', nav);
    Array.prototype.forEach.call(document.querySelectorAll('.nav-link'), function (a) {
      a.classList.toggle('active', a.getAttribute('data-route') === nav);
    });
    if (!main.firstChild) setMain(h('p', { class: 'loading', text: 'Loading…' }));
    // Pages that do not read the fleet themselves still refresh the sidebar and banner.
    if (/^(actors|canaries|alerts|s)$/.test(section) && !(section === 'actors' && p[1]))
      loadFleet().catch(function () {});
    if (section === 'live') return liveView(gen);
    if (section === 'traffic') return trafficView(gen, p[1] || '', p[2] || '');
    if (section === 'actors' && p[1]) return actorView(gen, p[1]);
    if (section === 'actors') return actorsView(gen);
    if (section === 'operators' && p[1]) return operatorView(gen, p[1]);
    if (section === 'canaries') return canariesView(gen, p[1] === 'reused');
    if (section === 'alerts') return alertsView(gen);
    if (section === 'settings') return settingsView(gen);
    if (section === 's' && p[1] && p[2]) return detailView(gen, p[1], p[2]);
    if (section === 'sensor' && p[1]) return sessionsView(gen, { sensor: p[1] });
    if (section === 'sessions') return sessionsView(gen, p[1] ? { category: p[1] } : null);
    fleetView(gen);
    state.timer = setInterval(function () {
      fleetView(gen);
    }, 10000);
  }

  loadSync();

  window.addEventListener('hashchange', function () {
    fill(main);
    window.scrollTo(0, 0);
    render();
  });
  render();
})();
