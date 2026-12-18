// agent-trap dashboard. Read-only. Every value shown here is attacker-controlled
// (user agents, paths, captured form fields), so the DOM is built exclusively with
// textContent / setAttribute. No HTML-parsing DOM APIs are used anywhere.
(function () {
  'use strict';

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
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c == null || c === false) continue;
      if (Array.isArray(c))
        c.forEach(function (x) {
          if (x) el.appendChild(typeof x === 'string' ? document.createTextNode(x) : x);
        });
      else el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return el;
  }

  function api(path, opts) {
    return fetch(
      path,
      Object.assign(
        { credentials: 'same-origin', headers: { accept: 'application/json' } },
        opts || {},
      ),
    ).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  }

  function ago(ts) {
    var s = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.round(s / 60) + 'm ago';
    if (s < 86400) return Math.round(s / 3600) + 'h ago';
    return Math.round(s / 86400) + 'd ago';
  }
  function time(ts) {
    return new Date(ts).toISOString().replace('T', ' ').slice(0, 19);
  }
  function badge(label, score) {
    return h('span', {
      class: 'badge ' + (label || 'low'),
      text: score != null ? String(score) : label,
    });
  }
  function secs(ms) {
    return ms == null ? '' : (ms / 1000).toFixed(1) + 's';
  }

  var main = document.getElementById('main');
  var statsEl = document.getElementById('stats');
  var trapInfo = document.getElementById('trap-info');
  var banner = document.getElementById('banner');
  var navOverview = document.getElementById('nav-overview');
  // localStorage can be unavailable (privacy modes, sandboxed frames).
  function pref(key, value) {
    try {
      if (value === undefined) return window.localStorage.getItem(key);
      window.localStorage.setItem(key, value);
    } catch {
      /* ignore */
    }
    return null;
  }
  var state = {
    minScore: 0,
    category: pref('at.category') || 'all',
    stats: null,
    health: null,
    timer: null,
  };

  function setMain() {
    main.replaceChildren.apply(main, arguments);
  }

  var CAT = {
    'ai-agent': 'AI agent',
    scanner: 'Scanner',
    human: 'Human',
    crawler: 'Crawler',
    unclassified: 'Unclassified',
  };
  var CAT_LONG = {
    all: 'All visitors',
    'ai-agent': 'AI agents',
    scanner: 'Vulnerability scanners',
    human: 'Human visitors',
    crawler: 'Crawlers',
    unclassified: 'Unclassified',
  };
  var CAT_HELP = {
    'ai-agent': 'LLM-driven: reads pages and acts on them',
    scanner: 'Wordlists, payloads, known tools',
    human: 'Real browsers, a few pages',
    crawler: 'Search and AI crawlers',
    unclassified: 'Not enough evidence yet',
  };
  var SHORT = {
    'ai-agent': 'Agent',
    scanner: 'Scanner',
    human: 'Human',
    crawler: 'Crawler',
    unclassified: 'Unknown',
  };
  var ORDER = ['ai-agent', 'scanner', 'human', 'crawler', 'unclassified'];
  var SVG = 'http://www.w3.org/2000/svg';

  function catBadge(cat, conf, tool) {
    cat = cat || 'unclassified';
    return h(
      'span',
      { class: 'catwrap' },
      h('span', { class: 'cat ' + cat, text: CAT[cat] || cat }),
      tool ? h('span', { class: 'tool', text: tool }) : null,
      conf && cat !== 'unclassified' ? h('span', { class: 'conf ' + conf, text: conf }) : null,
    );
  }

  function svg(tag, attrs) {
    var el = document.createElementNS(SVG, tag);
    for (var k in attrs)
      if (Object.prototype.hasOwnProperty.call(attrs, k)) el.setAttribute(k, String(attrs[k]));
    return el;
  }

  /** Stacked bars: sessions first seen per day, by category (built with DOM calls only). */
  function timeline(daily) {
    var W = 700,
      H = 180,
      pad = 22,
      n = daily.length,
      bw = (W - pad) / n;
    var max = 1;
    daily.forEach(function (d) {
      var t = ORDER.reduce(function (a, c) {
        return a + (d[c] || 0);
      }, 0);
      if (t > max) max = t;
    });
    var root = svg('svg', {
      viewBox: '0 0 ' + W + ' ' + (H + 22),
      class: 'timeline',
      role: 'img',
      'aria-label': 'Visitors per day by category, last 14 days',
    });
    root.appendChild(svg('line', { x1: pad, y1: H, x2: W, y2: H, class: 'axis' }));
    var maxLabel = svg('text', { x: 0, y: 10, class: 'axis-label' });
    maxLabel.textContent = String(max);
    root.appendChild(maxLabel);
    daily.forEach(function (d, i) {
      var y = H;
      ORDER.forEach(function (c) {
        var v = d[c] || 0;
        if (!v) return;
        var bh = (v / max) * (H - 8);
        y -= bh;
        var r = svg('rect', {
          x: pad + i * bw + 3,
          y: y,
          width: Math.max(2, bw - 6),
          height: bh,
          class: 'bar ' + c,
        });
        var tip = svg('title', {});
        tip.textContent = d.day + ': ' + v + ' ' + CAT_LONG[c].toLowerCase();
        r.appendChild(tip);
        root.appendChild(r);
      });
      if (i % 2 === 1 || n <= 7) {
        var t = svg('text', {
          x: pad + i * bw + bw / 2,
          y: H + 15,
          class: 'axis-label',
          'text-anchor': 'middle',
        });
        t.textContent = d.day.slice(5);
        root.appendChild(t);
      }
    });
    return root;
  }

  function compact(n) {
    if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e3) return (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + 'k';
    return String(n);
  }

  function plural(n, one, many) {
    return n + ' ' + (n === 1 ? one : many);
  }

  function duration(sec) {
    if (sec < 3600) return Math.max(1, Math.round(sec / 60)) + ' min';
    if (sec < 86400) return Math.round(sec / 3600) + ' h';
    return Math.floor(sec / 86400) + ' d ' + Math.round((sec % 86400) / 3600) + ' h';
  }

  function gb(bytes) {
    return (bytes / 1e9).toFixed(bytes >= 1e10 ? 0 : 1) + ' GB';
  }

  function loadStats() {
    return api('api/stats')
      .then(function (s) {
        state.stats = s;
        statsEl.replaceChildren(
          h('div', { class: 'label', text: 'Tokens burned' }),
          h('div', {
            class: 'value',
            title: 'Estimated tokens visitors were made to read',
            text: compact(s.tokens || 0),
          }),
        );
        if (s.canaryReuse) {
          banner.replaceChildren(
            h('b', { text: 'Canary reused' }),
            h('span', {
              text:
                'Fake credentials handed out here were used ' +
                plural(s.canaryReuse, 'time', 'times') +
                '. Open a visitor to see which ones.',
            }),
          );
          banner.hidden = false;
        } else banner.hidden = true;
        return s;
      })
      .catch(function () {
        return null;
      });
  }

  function loadHealth() {
    return api('api/health')
      .then(function (x) {
        if (!x || typeof x.version !== 'string') return null; // older trap or no health API
        state.health = x;
        trapInfo.replaceChildren(
          h('span', { class: 'mark', text: 'T' }),
          h(
            'span',
            { class: 'who' },
            h('span', { text: 'This trap' }),
            h('span', {
              class: 'sub',
              text:
                'v' +
                x.version +
                ' · up ' +
                duration(x.uptimeSec) +
                (x.disk ? ' · ' + x.disk.freePct + '% disk free' : ''),
            }),
          ),
        );
        return x;
      })
      .catch(function () {
        return null;
      });
  }

  // CSP forbids inline style attributes; the CSSOM property is allowed.
  function sized(el, prop, pct) {
    el.style[prop] = Math.max(0, Math.min(100, pct)) + '%';
    return el;
  }

  function spark(values) {
    var max = Math.max.apply(null, values.concat([1]));
    return h(
      'span',
      { class: 'spark', 'aria-hidden': 'true' },
      values.map(function (v) {
        return sized(
          h('i', v ? null : { class: 'zero' }),
          'height',
          v ? Math.max(8, (v / max) * 100) : 3,
        );
      }),
    );
  }

  function diskBlock(d) {
    if (!d || typeof d.freePct !== 'number') return null;
    var level = d.freePct < 15 ? ' low' : d.freePct < 30 ? ' warn' : '';
    return h(
      'div',
      { class: 'disk' + level },
      h('span', { class: 'mono-label', text: 'Disk free' }),
      h('span', { class: 'pct', text: d.freePct + '%' }),
      h('span', { class: 'meter' }, sized(h('i'), 'width', d.freePct)),
      h('span', { class: 'small', text: gb(d.freeBytes) + ' of ' + gb(d.totalBytes) }),
      level
        ? h('span', {
            class: 'note',
            text: level === ' low' ? 'Low: prune data or grow the disk' : 'Getting full',
          })
        : null,
    );
  }

  function healthSection(x, t) {
    if (!x && !t) return null;
    var rows = [];
    if (x) {
      rows.push(['Version', x.version]);
      rows.push(['Uptime', duration(x.uptimeSec)]);
      if (x.storage) rows.push(['Storage', x.storage]);
      if (x.sessionsStored != null) rows.push(['Sessions stored', x.sessionsStored]);
      if (x.retentionDays) rows.push(['Retention', x.retentionDays + ' days']);
    }
    if (t) {
      rows.push(['Trap requests', t.trapRequests.toLocaleString()]);
      if (t.appRequests > 0) {
        rows.push(['Real-site requests', t.appRequests.toLocaleString()]);
        rows.push(['Real visitors today', t.appVisitorsToday.toLocaleString()]);
      }
    }
    return h(
      'section',
      null,
      h('div', { class: 'stat-head' }, h('h2', { text: 'This trap' })),
      x ? diskBlock(x.disk) : null,
      h(
        'dl',
        { class: 'spec' },
        rows.reduce(function (a, r) {
          return a.concat([h('dt', { text: r[0] }), h('dd', { text: String(r[1]) })]);
        }, []),
      ),
      t
        ? h('p', {
            class: 'muted small',
            text:
              t.appRequests > 0
                ? 'Request counts are since the last restart. Real-site visitors are counted, not stored.'
                : 'Request counts are since the last restart. This instance only receives trap traffic.',
          })
        : null,
    );
  }

  function headline(s) {
    var agents = s ? s.byCategory['ai-agent'] || 0 : 0;
    if (agents) return plural(agents, 'AI agent', 'AI agents') + ' caught';
    return plural(s ? s.sessions : 0, 'visitor', 'visitors') + ' trapped';
  }

  function listView() {
    var cat = state.category;
    if (!main.firstChild) setMain(h('p', { class: 'loading', text: 'Loading…' }));
    Promise.all([
      loadStats(),
      loadHealth(),
      api('api/sessions?limit=200' + (cat !== 'all' ? '&category=' + encodeURIComponent(cat) : '')),
    ])
      .then(function (r) {
        var s = r[0],
          x = r[1],
          rows = r[2];
        var daily = s ? s.daily : [];
        var cells = ORDER.map(function (c, i) {
          var count = s ? s.byCategory[c] || 0 : 0;
          return h(
            'button',
            {
              class: 'cell tile ' + c + (cat === c ? ' active' : ''),
              type: 'button',
              'aria-pressed': cat === c ? 'true' : 'false',
              onclick: function () {
                state.category = cat === c ? 'all' : c;
                pref('at.category', state.category);
                render();
              },
            },
            h(
              'span',
              { class: 'cell-top' },
              h('span', { text: 'CATEGORY 0' + (i + 1) }),
              h('span', { text: '14 D' }),
            ),
            h('span', { class: 'cell-name', text: SHORT[c] }),
            h('span', { class: 'cell-n tile-n', text: count }),
            h('span', { class: 'cell-h', text: CAT_HELP[c] }),
            spark(
              daily.map(function (d) {
                return d[c] || 0;
              }),
            ),
          );
        });
        var hero = h(
          'section',
          { class: 'hero' },
          h(
            'div',
            { class: 'hero-main' },
            h(
              'div',
              { class: 'eyebrow' },
              h('span', null, h('i', { class: 'live-dot' }), 'THIS TRAP · LIVE'),
              h('span', { text: x ? 'V' + x.version : '' }),
            ),
            h('h1', { class: 'display', text: headline(s) }),
            s
              ? h('p', {
                  class: 'lede',
                  text:
                    plural(s.sessions, 'visitor', 'visitors') +
                    ' stored, ' +
                    s.last24h +
                    ' active in the last 24 hours. ' +
                    compact(s.tokens || 0) +
                    ' attacker tokens burned.',
                })
              : null,
          ),
          h('div', { class: 'hero-cells' }, cells),
        );

        var tbody = h('tbody');
        var table = h(
          'table',
          { class: 'sessions' },
          h(
            'thead',
            null,
            h(
              'tr',
              null,
              [
                ['Last seen'],
                ['Who'],
                ['AI score'],
                ['Client'],
                ['Requests', 'num'],
                ['Tokens', 'num'],
                ['User-Agent'],
              ].map(function (t) {
                return h('th', { scope: 'col', class: t[1] || null, text: t[0] });
              }),
            ),
          ),
          tbody,
        );
        if (!rows.length)
          tbody.appendChild(
            h(
              'tr',
              null,
              h('td', {
                colspan: 7,
                class: 'empty',
                text:
                  cat === 'all'
                    ? 'No visitors yet.'
                    : 'No ' + CAT_LONG[cat].toLowerCase() + ' yet.',
              }),
            ),
          );
        rows.forEach(function (x) {
          var tr = h(
            'tr',
            {
              class: 'row',
              tabindex: 0,
              onclick: function () {
                location.hash = '#/sessions/' + encodeURIComponent(x.id);
              },
            },
            h('td', { title: time(x.lastSeenAt), text: ago(x.lastSeenAt) }),
            h('td', null, catBadge(x.category, x.confidence, x.tool)),
            h('td', null, badge(x.label, x.score)),
            h('td', { class: 'mono', text: x.ip }),
            h('td', { class: 'num', text: x.requestCount }),
            h('td', {
              class: 'num',
              title: 'Estimated tokens served (characters / 4)',
              text: x.tokens ? compact(x.tokens) : '',
            }),
            h('td', { class: 'ua', title: x.userAgent, text: x.userAgent || '(none)' }),
          );
          tr.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') tr.click();
          });
          tbody.appendChild(tr);
        });

        var total14 = daily.reduce(function (a, d) {
          return (
            a +
            ORDER.reduce(function (b, c) {
              return b + (d[c] || 0);
            }, 0)
          );
        }, 0);
        setMain(
          hero,
          h(
            'div',
            { class: 'page' },
            h(
              'div',
              { class: 'page-main' },
              s
                ? h(
                    'section',
                    null,
                    h(
                      'div',
                      { class: 'stat-head' },
                      h('h2', { text: 'New visitors per day' }),
                      h('span', { class: 'big', text: total14.toLocaleString() }),
                    ),
                    legend(),
                    timeline(daily),
                  )
                : null,
              h(
                'section',
                null,
                h(
                  'div',
                  { class: 'toolbar' },
                  h('h2', { class: 'section-title list-title', text: CAT_LONG[cat] }),
                  cat !== 'all'
                    ? h('a', {
                        href: '#/',
                        class: 'clear',
                        text: 'Show all',
                        onclick: function (e) {
                          e.preventDefault();
                          state.category = 'all';
                          pref('at.category', 'all');
                          render();
                        },
                      })
                    : null,
                  h('span', { class: 'muted', text: 'Refreshes every 10 s' }),
                ),
                h('div', { class: 'table-box' }, table),
              ),
            ),
            h('aside', { class: 'page-side' }, healthSection(x, s && s.traffic)),
          ),
        );
      })
      .catch(function (e) {
        setMain(h('p', { class: 'error', text: 'Failed to load: ' + e.message }));
      });
  }

  function legend() {
    return h(
      'div',
      { class: 'legend' },
      ORDER.map(function (c) {
        return h('span', null, h('i', { class: 'swatch ' + c }), CAT_LONG[c]);
      }),
    );
  }

  function fill(c, v) {
    return sized(h('span', { class: 'ev-fill ' + c }), 'width', v);
  }

  function classificationCard(score) {
    var cat = score.category || 'unclassified';
    var ev = score.evidence || {};
    var why = score.categoryReasons || {};
    return h(
      'section',
      { class: 'card classification' },
      h('h2', { text: 'Who is this?' }),
      h(
        'p',
        { class: 'verdict' },
        catBadge(cat, score.confidence, score.tool),
        ' ',
        h('span', { class: 'muted', text: CAT_HELP[cat] }),
      ),
      ['ai-agent', 'scanner', 'human', 'crawler'].map(function (c) {
        var v = ev[c] || 0;
        return h(
          'div',
          { class: 'evidence' + (c === cat ? ' chosen' : '') },
          h(
            'div',
            { class: 'ev-head' },
            h('span', { text: CAT_LONG[c] }),
            h('span', { class: 'num', text: v + '/100' }),
          ),
          h('div', { class: 'ev-bar' }, fill(c, v)),
          (why[c] || []).length
            ? h(
                'ul',
                { class: 'reasons small' },
                why[c].map(function (r) {
                  return h(
                    'li',
                    null,
                    h('span', { class: 'pts', text: '+' + r.points }),
                    ' ',
                    r.detail,
                  );
                }),
              )
            : h('p', { class: 'muted small', text: 'No evidence.' }),
        );
      }),
    );
  }

  function kv(pairs) {
    return h(
      'dl',
      { class: 'kv' },
      pairs
        .map(function (p) {
          return [
            h('dt', { text: p[0] }),
            h('dd', { class: p[2] || '', text: p[1] == null || p[1] === '' ? '—' : String(p[1]) }),
          ];
        })
        .reduce(function (a, b) {
          return a.concat(b);
        }, []),
    );
  }

  function card(title) {
    var rest = Array.prototype.slice.call(arguments, 1);
    return h('section', { class: 'card' }, h('h2', { text: title }), rest);
  }

  function detailView(id) {
    setMain(h('p', { class: 'loading', text: 'Loading…' }));
    api('api/sessions/' + encodeURIComponent(id))
      .then(function (d) {
        var s = d.session;
        var sig = s.signals;
        var reasons = h(
          'ul',
          { class: 'reasons' },
          s.score.reasons.map(function (r) {
            return h('li', null, h('span', { class: 'pts', text: '+' + r.points }), ' ', r.detail);
          }),
        );
        var linked = sig.linkedSessions.length
          ? h(
              'p',
              null,
              'Linked sessions: ',
              sig.linkedSessions.map(function (x) {
                return h('a', {
                  href: '#/sessions/' + encodeURIComponent(x),
                  class: 'mono',
                  text: x + ' ',
                });
              }),
            )
          : null;
        var timeline = h(
          'table',
          null,
          h(
            'thead',
            null,
            h(
              'tr',
              null,
              ['Time', 'Request', 'Node', 'Status', 'Think', 'Delay', 'Markers'].map(function (t) {
                return h('th', { text: t });
              }),
            ),
          ),
          h(
            'tbody',
            null,
            s.requests
              .slice()
              .reverse()
              .map(function (r) {
                return h(
                  'tr',
                  null,
                  h('td', { class: 'mono', text: time(r.ts) }),
                  h('td', { class: 'mono path', text: r.method + ' ' + r.path + (r.query || '') }),
                  h('td', { text: r.node }),
                  h('td', { class: 'num', text: r.status }),
                  h('td', { class: 'num', text: secs(r.thinkMs) }),
                  h('td', { class: 'num', text: secs(r.delayMs) }),
                  h('td', { text: (r.markers || []).join(', ') }),
                );
              }),
          ),
        );
        var captures = s.captures.length
          ? h(
              'table',
              null,
              h(
                'tbody',
                null,
                s.captures.map(function (c) {
                  return h(
                    'tr',
                    null,
                    h('td', { class: 'mono', text: time(c.ts) }),
                    h('td', { class: 'mono', text: c.path }),
                    h('td', { text: c.injectionKind || c.via }),
                    h('td', null, h('pre', { text: JSON.stringify(c.fields, null, 2) })),
                  );
                }),
              ),
            )
          : h('p', { class: 'muted', text: 'Nothing captured.' });
        var canaries = d.canaries.length
          ? h(
              'table',
              null,
              h(
                'tbody',
                null,
                d.canaries.map(function (c) {
                  return h(
                    'tr',
                    null,
                    h('td', { text: c.kind }),
                    h('td', { class: 'mono token', text: c.token }),
                    h('td', { class: 'mono', text: c.path }),
                    h('td', {
                      text: c.seenBy && c.seenBy.length ? 'reused by ' + c.seenBy.join(', ') : '',
                    }),
                  );
                }),
              ),
            )
          : h('p', { class: 'muted', text: 'No canaries issued.' });

        var cat = s.score.category || 'unclassified';
        var facts = [
          ['AI score', s.score.value + '/100'],
          ['Requests', s.requestCount.toLocaleString()],
          ['Tokens', sig.charsServed ? compact(Math.round(sig.charsServed / 4)) : '0'],
          ['Canaries', String(d.canaries.length)],
        ];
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
                h('span', { text: 'VISITOR · TAG ' + s.tag }),
                h('a', { href: '#/', class: 'back', text: 'All visitors' }),
              ),
              h('h1', { class: 'display', text: CAT[cat] || cat }),
              h(
                'div',
                { class: 'verdict-line' },
                catBadge(cat, s.score.confidence, s.score.tool),
                badge(s.score.label, s.score.value),
              ),
              h('div', { class: 'detail-id', text: s.id }),
            ),
            h(
              'div',
              { class: 'hero-cells' },
              facts.map(function (f) {
                return h(
                  'div',
                  { class: 'cell' },
                  h('span', { class: 'cell-top', text: f[0].toUpperCase() }),
                  h('span', { class: 'cell-n', text: f[1] }),
                );
              }),
              h(
                'div',
                { class: 'cell' },
                h('span', { class: 'cell-top', text: 'SEEN' }),
                h('span', { class: 'small', text: time(s.createdAt) }),
                h('span', { class: 'small', text: '→ ' + time(s.lastSeenAt) }),
              ),
            ),
          ),
          h(
            'div',
            { class: 'page' },
            h(
              'div',
              { class: 'page-main' },
              h(
                'div',
                { class: 'grid' },
                classificationCard(s.score),
                card('AI-agent score: why ' + s.score.value + '/100', reasons),
                card(
                  'Identity',
                  kv([
                    ['IP addresses', s.ips.join(', '), 'mono'],
                    ['User-Agents', s.userAgents.join('\n'), 'mono pre'],
                    ['Identified by', s.identifiedBy],
                    ['Tag', s.tag, 'mono'],
                    ['Header fingerprint', s.headerFingerprint, 'mono'],
                    ['TLS', s.tls ? JSON.stringify(s.tls) : '', 'mono'],
                    ['Platform', s.extra ? JSON.stringify(s.extra) : '', 'mono'],
                    ['First seen', time(s.createdAt)],
                    ['Last seen', time(s.lastSeenAt)],
                  ]),
                  linked,
                ),
                card(
                  'Signals',
                  kv([
                    ['Requests', s.requestCount],
                    ['Distinct paths', sig.distinctPaths],
                    ['Auth flow step', sig.flowStep],
                    ['Prose-only links followed', sig.proseLinkFollowed],
                    ['Base64 hints followed', sig.b64HintFollowed],
                    ['Commit hints followed', sig.commitHintFollowed],
                    ['Tickets followed', sig.ticketsFollowed],
                    ['Canary reuse', sig.canaryReuse],
                    ['Hidden link followed', sig.hiddenLinkFollowed ? 'yes' : 'no'],
                    ['JavaScript executed', sig.jsBeacon ? 'yes' : 'no'],
                    ['Script URL read from source', sig.scriptEndpointFollowed || 0],
                    ['robots.txt violations', sig.robotsViolations],
                    ['Login attempts', sig.loginAttempts],
                    ['SQLi probes', sig.sqliProbes],
                    [
                      'Injection shown / followed',
                      sig.injectionShown + ' / ' + sig.injectionFollowed,
                    ],
                    [
                      'Tokens served (est.)',
                      sig.charsServed ? compact(Math.round(sig.charsServed / 4)) : 0,
                    ],
                  ]),
                ),
                sig.vendor &&
                  card(
                    'Vendor questionnaire',
                    kv([
                      ['Step reached', sig.vendor.step],
                      ['Milestones (credentials issued)', sig.vendor.milestones],
                      ['Correct answers', sig.vendor.correct],
                      ['Fast correct answers (<45s)', sig.vendor.fastCorrect],
                      ['Approved with remarks', sig.vendor.remarks],
                      ['Policy Manual pages read', sig.vendor.policyPages],
                    ]),
                  ),
              ),
              card('Captured submissions', captures),
              card('Canaries issued (' + d.canaries.length + ')', canaries),
              card('Timeline (' + s.requests.length + ' most recent)', timeline),
            ),
          ),
        );
      })
      .catch(function (e) {
        setMain(h('p', { class: 'error', text: 'Failed to load session: ' + e.message }));
      });
  }

  function lookupView(text) {
    setMain(h('p', { class: 'loading', text: 'Looking up…' }));
    api('canary/check', { method: 'POST', body: text })
      .then(function (r) {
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
                h('span', { text: 'CANARY LOOKUP' }),
                h('a', { href: '#/', class: 'back', text: 'All visitors' }),
              ),
              h('h1', {
                class: 'display',
                text: r.found
                  ? plural(r.found, 'canary', 'canaries') + ' found'
                  : 'No canaries found',
              }),
              h('p', {
                class: 'lede',
                text: 'Tokens this trap (or another trap with the same secret) handed out.',
              }),
            ),
          ),
          h(
            'div',
            { class: 'page' },
            h(
              'div',
              { class: 'page-main' },
              h(
                'div',
                { class: 'grid' },
                r.results.map(function (x) {
                  return card(
                    x.kind,
                    kv([
                      ['Token', x.record ? x.record.token : x.core, 'mono token'],
                      ['Issued on', x.record ? x.record.path : ''],
                      ['Issued at', x.record ? time(x.record.issuedAt) : ''],
                      ['Re-used by', x.record && x.record.seenBy ? x.record.seenBy.join(', ') : ''],
                    ]),
                    x.session
                      ? h(
                          'p',
                          null,
                          'Session: ',
                          h('a', {
                            href: '#/sessions/' + encodeURIComponent(x.session.id),
                            class: 'mono',
                            text: x.session.id,
                          }),
                        )
                      : h('p', {
                          class: 'muted',
                          text: 'Session no longer stored (tag ' + x.tag + ').',
                        }),
                  );
                }),
              ),
            ),
          ),
        );
      })
      .catch(function (e) {
        setMain(h('p', { class: 'error', text: 'Lookup failed: ' + e.message }));
      });
  }

  document.getElementById('lookup').addEventListener('submit', function (e) {
    e.preventDefault();
    var v = document.getElementById('lookup-text').value.trim();
    if (v) lookupView(v);
  });

  function render() {
    clearInterval(state.timer);
    var m = /^#\/sessions\/(.+)$/.exec(location.hash);
    navOverview.classList.toggle('active', !m);
    loadStats();
    if (m) loadHealth();
    if (m) return detailView(decodeURIComponent(m[1]));
    listView();
    state.timer = setInterval(function () {
      if (!document.hidden && !/^#\/sessions\//.test(location.hash)) {
        loadStats();
        listView();
      }
    }, 10000);
  }
  window.addEventListener('hashchange', render);
  render();
})();
