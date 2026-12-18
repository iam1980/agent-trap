// agent-trap hub console. Read-only. Every value shown here is attacker-controlled
// (user agents, paths, IPs, captured fields) or sensor-controlled, so the DOM is built
// exclusively with textContent / setAttribute. No HTML-parsing DOM APIs anywhere.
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
    return el;
  }

  function str(v) {
    return v == null ? '' : String(v);
  }
  function num(v) {
    var n = Number(v);
    return isFinite(n) ? n : 0;
  }
  function ago(ts) {
    if (!ts) return 'never';
    var s = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.round(s / 60) + 'm ago';
    if (s < 86400) return Math.round(s / 3600) + 'h ago';
    return Math.round(s / 86400) + 'd ago';
  }
  function time(ts) {
    return ts ? new Date(num(ts)).toISOString().replace('T', ' ').slice(0, 19) : '';
  }
  // The trap stores the raw query string, with or without its "?".
  function qs(q) {
    q = str(q);
    return q ? (q.charAt(0) === '?' ? q : '?' + q) : '';
  }
  function clock(ts) {
    return new Date(num(ts)).toISOString().slice(11, 19);
  }
  function compact(n) {
    n = num(n);
    if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e3) return (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + 'k';
    return String(n);
  }
  function plural(n, one, many) {
    return n + ' ' + (n === 1 ? one : many);
  }
  function duration(sec) {
    sec = num(sec);
    if (sec < 3600) return Math.max(1, Math.round(sec / 60)) + ' min';
    if (sec < 86400) return Math.round(sec / 3600) + ' h';
    return Math.floor(sec / 86400) + ' d ' + Math.round((sec % 86400) / 3600) + ' h';
  }
  function gb(bytes) {
    bytes = num(bytes);
    return (bytes / 1e9).toFixed(bytes >= 1e10 ? 0 : 1) + ' GB';
  }
  // CSP forbids inline style attributes; the CSSOM property is allowed.
  function sized(el, prop, pct) {
    el.style[prop] = Math.max(0, Math.min(100, num(pct))) + '%';
    return el;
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
  function badge(label, score) {
    var l = /^(likely-llm-agent|suspicious-automation|low)$/.test(label) ? label : 'low';
    return h('span', { class: 'badge ' + l, text: score != null ? str(score) : l });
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

  function table(cols, rows, empty) {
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
        { class: 'sessions' },
        h(
          'thead',
          null,
          h(
            'tr',
            null,
            cols.map(function (c) {
              return h('th', { scope: 'col', class: c[1] || null, text: c[0] });
            }),
          ),
        ),
        tbody,
      ),
    );
  }
  function linkRow(href, cells) {
    var tr = h(
      'tr',
      {
        class: 'row',
        tabindex: 0,
        onclick: function () {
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

  var main = document.getElementById('main');
  var statsEl = document.getElementById('stats');
  var hubInfo = document.getElementById('hub-info');
  var banner = document.getElementById('banner');
  var state = { fleet: null, timer: null, gen: 0, live: null };

  function setMain() {
    main.replaceChildren.apply(main, arguments);
  }
  function fail(e) {
    setMain(
      h('p', { class: 'error', text: 'Could not load: ' + (e && e.message ? e.message : e) }),
    );
  }

  function hero(eyebrow, title, lede, cells) {
    return h(
      'section',
      { class: 'hero' },
      h(
        'div',
        { class: 'hero-main' },
        h('div', { class: 'eyebrow' }, eyebrow),
        h('h1', { class: 'display', text: title }),
        lede ? h('p', { class: 'lede', text: lede }) : null,
      ),
      cells ? h('div', { class: 'hero-cells' }, cells) : null,
    );
  }
  function liveEyebrow(label, right) {
    return [
      h('span', null, h('i', { class: 'live-dot' }), label),
      h('span', { text: right || '' }),
    ];
  }

  function loadFleet() {
    return api('api/fleet').then(function (f) {
      state.fleet = f;
      statsEl.replaceChildren(
        h('div', { class: 'label', text: 'Tokens burned' }),
        h('div', { class: 'value', text: compact(f.totals.tokens) }),
      );
      hubInfo.replaceChildren(
        h('span', { class: 'mark', text: 'H' }),
        h(
          'span',
          { class: 'who' },
          h('span', { text: 'Fleet hub' }),
          h('span', {
            class: 'sub',
            text:
              (f.hub ? 'v' + f.hub.version + ' · ' : '') +
              f.totals.online +
              '/' +
              f.totals.sensors +
              ' sensors online',
          }),
        ),
      );
      var off = f.sensors.filter(function (s) {
        return s.status === 'offline';
      });
      var low = f.sensors.filter(function (s) {
        return s.health && s.health.disk && num(s.health.disk.freePct) < 15;
      });
      var msgs = [];
      if (off.length)
        msgs.push(
          plural(off.length, 'sensor', 'sensors') +
            ' offline: ' +
            off
              .map(function (s) {
                return s.name;
              })
              .join(', '),
        );
      if (low.length)
        msgs.push(
          'Low disk on ' +
            low
              .map(function (s) {
                return s.name;
              })
              .join(', '),
        );
      if (msgs.length) {
        banner.replaceChildren(
          h('b', { text: 'Attention' }),
          h('span', { text: msgs.join('. ') + '.' }),
        );
        banner.hidden = false;
      } else banner.hidden = true;
      return f;
    });
  }

  // --- Fleet ----------------------------------------------------------------------------

  function sensorCard(s) {
    var x = s.health || {};
    var status = /^(online|offline|connecting)$/.test(s.status) ? s.status : 'offline';
    var agents = num(s.byCategory && s.byCategory['ai-agent']);
    return h(
      'article',
      { class: 'sensor ' + status },
      h(
        'div',
        { class: 'sensor-head' },
        h('span', { class: 'status-dot ' + status, title: status }),
        h('a', {
          class: 'sensor-name',
          href: '#/sensor/' + encodeURIComponent(s.name),
          text: s.name,
        }),
        h('span', { class: 'mono-label', text: s.region || '' }),
      ),
      h(
        'div',
        { class: 'sensor-sub mono' },
        h('span', { text: status.toUpperCase() }),
        h('span', { text: typeof x.version === 'string' ? 'v' + x.version : '' }),
        h('span', {
          text: status === 'online' ? 'up ' + duration(x.uptimeSec) : 'last ok ' + ago(s.lastOk),
        }),
      ),
      s.lastError && status !== 'online'
        ? h('p', { class: 'error small', text: s.lastError })
        : null,
      h(
        'dl',
        { class: 'spec sensor-spec' },
        h('dt', { text: 'Sessions' }),
        h('dd', { text: num(s.sessions).toLocaleString() }),
        h('dt', { text: 'AI agents' }),
        h('dd', { text: agents.toLocaleString() }),
        h('dt', { text: 'Tokens burned' }),
        h('dd', { text: compact(s.tokens) }),
        h('dt', { text: 'Last visitor' }),
        h('dd', { text: s.lastSeen ? ago(s.lastSeen) : '—' }),
      ),
      h(
        'div',
        { class: 'sensor-spark' },
        h('span', { class: 'mono-label', text: 'Requests · 48 h' }),
        spark(s.hourly || []),
      ),
      diskBlock(x.disk) ||
        h(
          'div',
          { class: 'disk unknown' },
          h('span', { class: 'mono-label', text: 'Disk free' }),
          h('span', { class: 'pct', text: '—' }),
        ),
    );
  }

  function fleetView(gen) {
    Promise.all([loadFleet(), api('api/events?limit=12')])
      .then(function (r) {
        if (gen !== state.gen) return;
        var f = r[0],
          events = r[1].events;
        var t = f.totals;
        var cells = ORDER.map(function (c, i) {
          return h(
            'a',
            { class: 'cell tile ' + c, href: '#/sessions/' + c },
            h(
              'span',
              { class: 'cell-top' },
              h('span', { text: 'CATEGORY 0' + (i + 1) }),
              h('span', { text: 'ALL' }),
            ),
            h('span', { class: 'cell-name', text: SHORT[c] }),
            h('span', { class: 'cell-n tile-n', text: num(t.byCategory[c]) }),
          );
        });
        var agents = num(t.byCategory['ai-agent']);
        setMain(
          hero(
            liveEyebrow('FLEET · LIVE', t.online + '/' + t.sensors + ' ONLINE'),
            agents
              ? plural(agents, 'AI agent', 'AI agents') + ' caught'
              : plural(t.sessions, 'visitor', 'visitors') + ' trapped',
            'Across ' +
              plural(t.sensors, 'sensor', 'sensors') +
              '. ' +
              compact(t.tokens) +
              ' attacker tokens burned.',
            cells,
          ),
          h(
            'div',
            { class: 'page' },
            h(
              'div',
              { class: 'page-main' },
              h(
                'section',
                null,
                h(
                  'div',
                  { class: 'toolbar' },
                  h('h2', { class: 'section-title', text: 'Sensors' }),
                  h('span', { class: 'muted', text: 'Refreshes every 10 s' }),
                ),
                f.sensors.length
                  ? h('div', { class: 'sensor-grid' }, f.sensors.map(sensorCard))
                  : h(
                      'div',
                      { class: 'empty-box' },
                      h('p', { text: 'No sensors yet. Add one from a terminal:' }),
                      h('pre', {
                        text: 'agent-trap hub add <name> http://localhost:9091 --token <hub token>',
                      }),
                    ),
              ),
            ),
            h(
              'aside',
              { class: 'page-side' },
              h(
                'section',
                null,
                h(
                  'div',
                  { class: 'stat-head' },
                  h('h2', { text: 'Latest' }),
                  h('a', { href: '#/live', text: 'Live feed' }),
                ),
                events.length
                  ? h('ol', { class: 'feed compact' }, events.reverse().map(eventItem))
                  : h('p', { class: 'muted', text: 'Nothing yet.' }),
              ),
            ),
          ),
        );
      })
      .catch(fail);
  }

  // --- Live feed ------------------------------------------------------------------------

  var EV = {
    'session.new': 'New session',
    request: 'Request',
    reclassified: 'Reclassified',
    'canary.reused': 'Canary reused',
    'sensor.reset': 'Sensor reset',
  };
  function eventText(e) {
    var d = e.data || {};
    switch (e.type) {
      case 'request':
        return str(d.method) + ' ' + str(d.path) + qs(d.query) + ' → ' + str(d.status);
      case 'session.new':
        return str(d.ip) + ' · ' + (str(d.userAgent).slice(0, 120) || '(no user agent)');
      case 'reclassified':
        return (CAT[d.from] || str(d.from)) + ' → ' + (CAT[d.to] || str(d.to));
      case 'canary.reused':
        return (
          plural(num(d.count), 'credential', 'credentials') +
          ' reused' +
          (d.crossSensor ? ' (issued on another sensor)' : '')
        );
      case 'sensor.reset':
        return 'Store was reset; re-reading from the start';
      default:
        return '';
    }
  }
  function eventItem(e, onpick) {
    var type = Object.prototype.hasOwnProperty.call(EV, e.type) ? e.type : 'other';
    var li = h(
      'li',
      {
        class: 'ev ev-' + type.replace('.', '-') + (e.data && e.data.crossSensor ? ' cross' : ''),
        tabindex: 0,
        onclick: function () {
          if (typeof onpick === 'function') onpick(e, li);
          else if (e.session) location.hash = sessionHref(e.sensor, e.session);
        },
      },
      h('span', { class: 'ev-time mono', title: time(e.ts), text: clock(e.ts) }),
      h('span', { class: 'ev-sensor mono', text: str(e.sensor) }),
      e.category
        ? h('span', { class: 'cat ' + catClass(e.category), text: SHORT[catClass(e.category)] })
        : h('span'),
      h('span', { class: 'ev-type', text: EV[type] || str(e.type) }),
      h('span', { class: 'ev-text', text: eventText(e) }),
    );
    li.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') li.click();
    });
    return li;
  }

  function liveView(gen) {
    var list = h('ol', { class: 'feed' });
    var inspector = h(
      'div',
      { class: 'inspector' },
      h('p', { class: 'muted', text: 'Select an event to inspect it.' }),
    );
    var count = h('span', { class: 'muted', text: '' });
    var filter = { sensor: '', type: '' };
    var seen = 0;
    var events = [];

    function pick(e, li) {
      Array.prototype.forEach.call(list.querySelectorAll('.ev.picked'), function (x) {
        x.classList.remove('picked');
      });
      li.classList.add('picked');
      var d = e.data || {};
      var rows = [
        ['Time', time(e.ts)],
        ['Sensor', e.sensor],
        ['Event', EV[e.type] || e.type],
        ['Session', e.session || '—'],
      ];
      Object.keys(d).forEach(function (k) {
        var v = d[k];
        if (v == null || v === '') return;
        rows.push([k, typeof v === 'object' ? JSON.stringify(v) : v]);
      });
      inspector.replaceChildren(
        h('h3', { text: EV[e.type] || str(e.type) }),
        h(
          'dl',
          { class: 'spec' },
          rows.map(function (r) {
            return [h('dt', { text: str(r[0]) }), h('dd', { class: 'mono', text: str(r[1]) })];
          }),
        ),
        e.session
          ? h('a', {
              class: 'button',
              href: sessionHref(e.sensor, e.session),
              text: 'Open session',
            })
          : null,
      );
    }
    function shown(e) {
      return (
        (!filter.sensor || e.sensor === filter.sensor) && (!filter.type || e.type === filter.type)
      );
    }
    function redraw() {
      list.replaceChildren.apply(
        list,
        events
          .filter(shown)
          .slice(-300)
          .reverse()
          .map(function (e) {
            return eventItem(e, pick);
          }),
      );
      count.textContent = plural(seen, 'event', 'events') + ' since opened';
    }
    function push(batch) {
      events = events.concat(batch).slice(-2000);
      redraw();
    }
    function select(name, options, onchange) {
      var s = h(
        'select',
        { 'aria-label': name },
        options.map(function (o) {
          return h('option', { value: o[0], text: o[1] });
        }),
      );
      s.addEventListener('change', function () {
        onchange(s.value);
        redraw();
      });
      return s;
    }

    loadFleet()
      .then(function (f) {
        if (gen !== state.gen) return;
        setMain(
          hero(
            liveEyebrow('LIVE FEED', f.totals.online + '/' + f.totals.sensors + ' ONLINE'),
            'Live feed',
            'Every request, new session and canary reuse across the fleet, as it happens.',
          ),
          h(
            'div',
            { class: 'page' },
            h(
              'div',
              { class: 'page-main' },
              h(
                'div',
                { class: 'toolbar' },
                select(
                  'Sensor',
                  [['', 'All sensors']].concat(
                    f.sensors.map(function (s) {
                      return [s.name, s.name];
                    }),
                  ),
                  function (v) {
                    filter.sensor = v;
                  },
                ),
                select(
                  'Event type',
                  [['', 'All events']].concat(
                    Object.keys(EV).map(function (k) {
                      return [k, EV[k]];
                    }),
                  ),
                  function (v) {
                    filter.type = v;
                  },
                ),
                count,
              ),
              list,
            ),
            h('aside', { class: 'page-side' }, h('section', null, inspector)),
          ),
        );
        return api('api/events?limit=200');
      })
      .then(function (r) {
        if (!r || gen !== state.gen) return;
        push(r.events);
        var after = r.lastSeq;
        (function poll() {
          if (gen !== state.gen) return;
          api('api/events?after=' + after + '&wait=25&limit=500')
            .then(function (n) {
              if (gen !== state.gen) return;
              after = n.lastSeq;
              if (n.events.length) {
                seen += n.events.length;
                push(n.events);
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

  // --- Traffic --------------------------------------------------------------------------

  function timeline(days) {
    var W = 700,
      H = 180,
      pad = 22,
      n = days.length,
      bw = (W - pad) / Math.max(1, n);
    var max = 1;
    days.forEach(function (d) {
      var t = ORDER.reduce(function (a, c) {
        return a + num(d.byCategory[c]);
      }, 0);
      if (t > max) max = t;
    });
    var root = svg('svg', {
      viewBox: '0 0 ' + W + ' ' + (H + 22),
      class: 'timeline',
      role: 'img',
      'aria-label': 'New sessions per day by category',
    });
    root.appendChild(svg('line', { x1: pad, y1: H, x2: W, y2: H, class: 'axis' }));
    var maxLabel = svg('text', { x: 0, y: 10, class: 'axis-label' });
    maxLabel.textContent = String(max);
    root.appendChild(maxLabel);
    days.forEach(function (d, i) {
      var y = H;
      ORDER.forEach(function (c) {
        var v = num(d.byCategory[c]);
        if (!v) return;
        var bh = (v / max) * (H - 8);
        y -= bh;
        var r = svg('rect', {
          x: pad + i * bw + 1,
          y: y,
          width: Math.max(1, bw - 2),
          height: bh,
          class: 'bar ' + c,
        });
        var tip = svg('title', {});
        tip.textContent = str(d.day) + ': ' + v + ' ' + CAT[c];
        r.appendChild(tip);
        root.appendChild(r);
      });
      if (i % Math.ceil(n / 10) === 0) {
        var t = svg('text', {
          x: pad + i * bw + bw / 2,
          y: H + 15,
          class: 'axis-label',
          'text-anchor': 'middle',
        });
        t.textContent = str(d.day).slice(5);
        root.appendChild(t);
      }
    });
    return root;
  }
  function legend() {
    return h(
      'div',
      { class: 'legend' },
      ORDER.slice(0, 4).map(function (c) {
        return h('span', null, h('i', { class: 'swatch ' + c }), CAT[c]);
      }),
    );
  }

  function trafficView(gen, sensor) {
    Promise.all([
      loadFleet(),
      api('api/traffic?days=30' + (sensor ? '&sensor=' + encodeURIComponent(sensor) : '')),
    ])
      .then(function (r) {
        if (gen !== state.gen) return;
        var f = r[0],
          days = r[1].days;
        var totals = {},
          bySensor = {},
          tokens = 0;
        days.forEach(function (d) {
          ORDER.forEach(function (c) {
            totals[c] = (totals[c] || 0) + num(d.byCategory[c]);
          });
          Object.keys(d.bySensor).forEach(function (s) {
            bySensor[s] = (bySensor[s] || 0) + num(d.bySensor[s]);
          });
          tokens += num(d.tokens);
        });
        var all = ORDER.reduce(function (a, c) {
          return a + totals[c];
        }, 0);
        var tabs = h(
          'div',
          { class: 'tabs', role: 'tablist' },
          [['', 'All sensors']]
            .concat(
              f.sensors.map(function (s) {
                return [s.name, s.name];
              }),
            )
            .map(function (t) {
              return h('a', {
                class: 'tab' + ((sensor || '') === t[0] ? ' active' : ''),
                href: '#/traffic' + (t[0] ? '/' + encodeURIComponent(t[0]) : ''),
                text: t[1],
              });
            }),
        );
        var cells = ORDER.map(function (c, i) {
          return h(
            'div',
            { class: 'cell tile ' + c },
            h(
              'span',
              { class: 'cell-top' },
              h('span', { text: 'CATEGORY 0' + (i + 1) }),
              h('span', { text: '30 D' }),
            ),
            h('span', { class: 'cell-name', text: SHORT[c] }),
            h('span', { class: 'cell-n tile-n', text: totals[c] }),
            spark(
              days.map(function (d) {
                return num(d.byCategory[c]);
              }),
            ),
          );
        });
        var max = Math.max.apply(
          null,
          Object.keys(bySensor)
            .map(function (k) {
              return bySensor[k];
            })
            .concat([1]),
        );
        setMain(
          hero(
            liveEyebrow('TRAFFIC · 30 DAYS', sensor ? str(sensor).toUpperCase() : 'ALL SENSORS'),
            'Traffic',
            plural(all, 'new session', 'new sessions') +
              ' in 30 days. ' +
              compact(tokens) +
              ' tokens burned.',
            cells,
          ),
          h(
            'div',
            { class: 'page' },
            h(
              'div',
              { class: 'page-main' },
              tabs,
              h(
                'section',
                null,
                h(
                  'div',
                  { class: 'stat-head' },
                  h('h2', { text: 'New sessions per day' }),
                  h('span', { class: 'big', text: all.toLocaleString() }),
                ),
                legend(),
                timeline(days),
              ),
            ),
            h(
              'aside',
              { class: 'page-side' },
              h(
                'section',
                null,
                h('div', { class: 'stat-head' }, h('h2', { text: 'By sensor' })),
                h(
                  'dl',
                  { class: 'spec bars' },
                  Object.keys(bySensor)
                    .sort(function (a, b) {
                      return bySensor[b] - bySensor[a];
                    })
                    .map(function (k) {
                      return [
                        h('dt', { text: k }),
                        h(
                          'dd',
                          null,
                          h(
                            'span',
                            { class: 'meter' },
                            sized(h('i'), 'width', (bySensor[k] / max) * 100),
                          ),
                          h('span', { text: bySensor[k] }),
                        ),
                      ];
                    }),
                ),
              ),
            ),
          ),
        );
      })
      .catch(fail);
  }

  // --- Sessions -------------------------------------------------------------------------

  function sessionRows(rows) {
    return rows.map(function (x) {
      return linkRow(sessionHref(x.sensor, x.id), [
        h('td', { title: time(x.lastSeenAt), text: ago(x.lastSeenAt) }),
        h('td', { class: 'mono', text: str(x.sensor) }),
        h('td', null, catBadge(x.category, x.confidence, x.tool)),
        h('td', null, badge(x.label, x.score)),
        h('td', { class: 'mono', text: str(x.ip) }),
        h('td', { class: 'num', text: num(x.requestCount) }),
        h('td', { class: 'num', text: x.tokens ? compact(x.tokens) : '' }),
        h('td', { class: 'ua', title: str(x.userAgent), text: str(x.userAgent) || '(none)' }),
      ]);
    });
  }
  var SESSION_COLS = [
    ['Last seen'],
    ['Sensor'],
    ['Who'],
    ['AI score'],
    ['Client'],
    ['Requests', 'num'],
    ['Tokens', 'num'],
    ['User-Agent'],
  ];

  function sessionsView(gen, filter) {
    var isSensor = filter && filter.sensor;
    var q = isSensor
      ? 'sensor=' + encodeURIComponent(filter.sensor)
      : filter && filter.category
        ? 'category=' + encodeURIComponent(filter.category)
        : '';
    Promise.all([loadFleet(), api('api/sessions?limit=300&' + q)])
      .then(function (r) {
        if (gen !== state.gen) return;
        var f = r[0],
          rows = r[1];
        var s = isSensor
          ? f.sensors.filter(function (x) {
              return x.name === filter.sensor;
            })[0]
          : null;
        var title = isSensor
          ? str(filter.sensor)
          : filter && filter.category
            ? CAT[catClass(filter.category)] + 's'
            : 'All sessions';
        setMain(
          hero(
            h('a', { class: 'back', href: '#/', text: '← Fleet' }),
            title,
            isSensor && s
              ? str(s.url) + (s.region ? ' · ' + s.region : '')
              : plural(rows.length, 'session', 'sessions') + ' (newest first).',
          ),
          h(
            'div',
            { class: 'page' },
            h(
              'div',
              { class: 'page-main' },
              table(SESSION_COLS, sessionRows(rows), 'No sessions yet.'),
            ),
            s ? h('aside', { class: 'page-side' }, h('section', null, sensorCard(s))) : null,
          ),
        );
      })
      .catch(fail);
  }

  function detailView(gen, sensor, id) {
    api('api/sessions/' + encodeURIComponent(sensor) + '/' + encodeURIComponent(id))
      .then(function (d) {
        if (gen !== state.gen) return;
        var s = d.session,
          x = s.extra || {};
        var reasons = (x.score && Array.isArray(x.score.reasons) && x.score.reasons) || [];
        var facts = [
          ['Sensor', s.sensor],
          ['Category', CAT[catClass(s.category)]],
          ['AI score', s.score],
          ['Requests', s.requestCount],
          ['Tokens', compact(s.tokens)],
          ['First seen', time(s.createdAt)],
        ];
        setMain(
          hero(
            h('a', {
              class: 'back',
              href: '#/sensor/' + encodeURIComponent(s.sensor),
              text: '← ' + str(s.sensor),
            }),
            str(s.ip) || str(s.id),
            str(s.userAgent) || '(no user agent)',
            facts.map(function (f) {
              return h(
                'div',
                { class: 'cell' },
                h('span', { class: 'cell-top', text: str(f[0]).toUpperCase() }),
                h('span', { class: 'cell-n', text: str(f[1]) }),
              );
            }),
          ),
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
                        'Canary credentials tie this session to ' +
                        plural(d.linked.length, 'other session', 'other sessions') +
                        '.',
                    }),
                    table(SESSION_COLS, sessionRows(d.linked), ''),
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
                  [['Time'], ['Method'], ['Path'], ['Status', 'num'], ['Node'], ['Markers']],
                  d.requests.map(function (q) {
                    return h(
                      'tr',
                      null,
                      h('td', { class: 'mono', text: time(q.ts) }),
                      h('td', { class: 'mono', text: str(q.method) }),
                      h('td', {
                        class: 'mono path',
                        title: str(q.path) + qs(q.query),
                        text: str(q.path) + qs(q.query),
                      }),
                      h('td', { class: 'num', text: str(q.status) }),
                      h('td', { class: 'mono', text: str(q.node) }),
                      h('td', {
                        class: 'mono',
                        text: Array.isArray(q.markers) ? q.markers.join(' ') : '',
                      }),
                    );
                  }),
                  'No requests stored.',
                ),
              ),
            ),
            h(
              'aside',
              { class: 'page-side' },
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
                      { class: 'spec' },
                      d.canaries.slice(0, 50).map(function (c) {
                        return [
                          h('dt', { text: str(c.kind) }),
                          h('dd', {
                            class: 'mono',
                            title: str(c.path),
                            text: str(c.token).slice(0, 40),
                          }),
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

  // --- Actors ---------------------------------------------------------------------------

  function actorsView(gen) {
    api('api/actors')
      .then(function (list) {
        if (gen !== state.gen) return;
        var cross = list.filter(function (a) {
          return a.crossSensor;
        }).length;
        setMain(
          hero(
            liveEyebrow('ACTORS', 'CANARY-LINKED'),
            plural(list.length, 'actor', 'actors'),
            'Sessions tied together because one presented fake credentials handed to another. ' +
              cross +
              ' crossed sensors.',
          ),
          h(
            'div',
            { class: 'page' },
            h(
              'div',
              { class: 'page-main' },
              table(
                [
                  ['Actor'],
                  ['Last seen'],
                  ['Sensors'],
                  ['Sessions', 'num'],
                  ['Links', 'num'],
                  ['Tokens', 'num'],
                ],
                list.map(function (a) {
                  return linkRow('#/actors/' + encodeURIComponent(a.id), [
                    h('td', { class: 'mono', text: str(a.id) }),
                    h('td', { title: time(a.lastSeen), text: ago(a.lastSeen) }),
                    h(
                      'td',
                      null,
                      a.crossSensor
                        ? h('span', { class: 'pill cross', text: 'CROSS-SENSOR' })
                        : null,
                      ' ' + a.sensors.join(', '),
                    ),
                    h('td', { class: 'num', text: a.members.length }),
                    h('td', { class: 'num', text: a.links.length }),
                    h('td', { class: 'num', text: compact(a.tokens) }),
                  ]);
                }),
                'No linked sessions yet. Actors appear when a canary issued to one session is used by another.',
              ),
            ),
          ),
        );
      })
      .catch(fail);
  }

  function actorView(gen, id) {
    api('api/actors')
      .then(function (list) {
        if (gen !== state.gen) return;
        var a = list.filter(function (x) {
          return x.id === id;
        })[0];
        if (!a) return setMain(h('p', { class: 'error', text: 'Actor not found.' }));
        var cells = [
          ['Sessions', a.members.length],
          ['Sensors', a.sensors.length],
          ['Tokens', compact(a.tokens)],
          ['First seen', time(a.firstSeen).slice(0, 10)],
        ].map(function (f) {
          return h(
            'div',
            { class: 'cell' },
            h('span', { class: 'cell-top', text: str(f[0]).toUpperCase() }),
            h('span', { class: 'cell-n', text: str(f[1]) }),
          );
        });
        setMain(
          hero(
            h('a', { class: 'back', href: '#/actors', text: '← Actors' }),
            'Actor ' + str(a.id),
            a.crossSensor
              ? 'Seen on ' +
                  a.sensors.join(', ') +
                  '. Credentials issued on one sensor were used on another.'
              : 'Seen on ' + a.sensors.join(', ') + '.',
            cells,
          ),
          h(
            'div',
            { class: 'page' },
            h(
              'div',
              { class: 'page-main' },
              h(
                'section',
                null,
                h('h2', { class: 'section-title', text: 'Sessions' }),
                table(SESSION_COLS, sessionRows(a.members), ''),
              ),
              h(
                'section',
                null,
                h('h2', { class: 'section-title', text: 'Canary trail' }),
                table(
                  [['Kind'], ['Issued on'], [''], ['Used on']],
                  a.links.map(function (l) {
                    return h(
                      'tr',
                      null,
                      h('td', { class: 'mono', text: str(l.kind) }),
                      h(
                        'td',
                        null,
                        h('a', {
                          class: 'mono',
                          href: sessionHref(l.issuedOn.sensor, l.issuedOn.id),
                          text: str(l.issuedOn.sensor) + ' / ' + str(l.issuedOn.id),
                        }),
                      ),
                      h('td', { text: '→' }),
                      h(
                        'td',
                        null,
                        h('a', {
                          class: 'mono',
                          href: sessionHref(l.seenOn.sensor, l.seenOn.id),
                          text: str(l.seenOn.sensor) + ' / ' + str(l.seenOn.id),
                        }),
                      ),
                    );
                  }),
                  '',
                ),
              ),
            ),
          ),
        );
      })
      .catch(fail);
  }

  // --- router ---------------------------------------------------------------------------

  function route() {
    var parts = location.hash
      .replace(/^#\/?/, '')
      .split('/')
      .map(function (p) {
        try {
          return decodeURIComponent(p);
        } catch {
          return '';
        }
      });
    return parts;
  }

  function render() {
    var gen = ++state.gen;
    clearInterval(state.timer);
    var p = route();
    var section = p[0] || 'fleet';
    var nav =
      {
        fleet: 'fleet',
        sensor: 'fleet',
        sessions: 'fleet',
        s: 'fleet',
        live: 'live',
        traffic: 'traffic',
        actors: 'actors',
      }[section] || 'fleet';
    Array.prototype.forEach.call(document.querySelectorAll('.nav-link'), function (a) {
      a.classList.toggle('active', a.getAttribute('data-route') === nav);
    });
    if (!main.firstChild) setMain(h('p', { class: 'loading', text: 'Loading…' }));
    if (section === 'live') return liveView(gen);
    if (section === 'traffic') return trafficView(gen, p[1] || '');
    if (section === 'actors' && p[1]) return actorView(gen, p[1]);
    if (section === 'actors') return actorsView(gen);
    if (section === 's' && p[1] && p[2]) return detailView(gen, p[1], p[2]);
    if (section === 'sensor' && p[1]) return sessionsView(gen, { sensor: p[1] });
    if (section === 'sessions') return sessionsView(gen, p[1] ? { category: p[1] } : null);
    fleetView(gen);
    state.timer = setInterval(function () {
      fleetView(gen);
    }, 10000);
  }

  window.addEventListener('hashchange', function () {
    main.replaceChildren();
    window.scrollTo(0, 0);
    render();
  });
  render();
})();
