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
  var state = { minScore: Number(pref('at.minScore') || 0), timer: null };

  function setMain() {
    main.replaceChildren.apply(main, arguments);
  }

  function loadStats() {
    api('api/stats')
      .then(function (s) {
        statsEl.replaceChildren(
          h('span', { class: 'stat' }, h('b', { text: s.sessions }), ' sessions'),
          h(
            'span',
            { class: 'stat' },
            h('b', { text: s.byLabel['likely-llm-agent'] || 0 }),
            ' likely agents',
          ),
          h('span', { class: 'stat' }, h('b', { text: s.last24h }), ' in 24h'),
          h(
            'span',
            { class: 'stat' },
            h('b', { text: s.canaryReuse == null ? '—' : s.canaryReuse }),
            ' canary reuse since restart',
          ),
        );
      })
      .catch(function () {});
  }

  function listView() {
    var select = h('select', { 'aria-label': 'Minimum score' });
    [
      [0, 'All sessions'],
      [40, 'Score ≥ 40'],
      [70, 'Score ≥ 70'],
    ].forEach(function (o) {
      var opt = h('option', { value: o[0], text: o[1] });
      if (o[0] === state.minScore) opt.selected = true;
      select.appendChild(opt);
    });
    select.addEventListener('change', function () {
      state.minScore = Number(select.value);
      pref('at.minScore', String(state.minScore));
      render();
    });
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
          ['Last seen', 'Score', 'Classification', 'Client', 'Requests', 'User-Agent'].map(
            function (t) {
              return h('th', { text: t });
            },
          ),
        ),
      ),
      tbody,
    );
    setMain(
      h(
        'div',
        { class: 'toolbar' },
        select,
        h('span', { class: 'muted', text: 'Auto-refreshes every 10 s' }),
      ),
      table,
    );
    api('api/sessions?limit=200&minScore=' + state.minScore)
      .then(function (rows) {
        if (!rows.length)
          tbody.appendChild(
            h('tr', null, h('td', { colspan: 6, class: 'empty', text: 'No sessions yet.' })),
          );
        rows.forEach(function (s) {
          var tr = h(
            'tr',
            {
              class: 'row',
              tabindex: 0,
              onclick: function () {
                location.hash = '#/sessions/' + encodeURIComponent(s.id);
              },
            },
            h('td', { title: time(s.lastSeenAt), text: ago(s.lastSeenAt) }),
            h('td', null, badge(s.label, s.score)),
            h('td', { text: s.classification }),
            h('td', { class: 'mono', text: s.ip }),
            h('td', { class: 'num', text: s.requestCount }),
            h('td', { class: 'ua', title: s.userAgent, text: s.userAgent || '(none)' }),
          );
          tr.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') tr.click();
          });
          tbody.appendChild(tr);
        });
      })
      .catch(function (e) {
        tbody.replaceChildren(
          h(
            'tr',
            null,
            h('td', { colspan: 6, class: 'error', text: 'Failed to load: ' + e.message }),
          ),
        );
      });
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
    setMain(h('p', { class: 'muted', text: 'Loading…' }));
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

        setMain(
          h('p', null, h('a', { href: '#/', text: '← All sessions' })),
          h(
            'div',
            { class: 'title' },
            h('h1', { class: 'mono', text: s.id }),
            badge(s.score.label, s.score.value),
            h('span', { class: 'cls', text: s.score.classification }),
          ),
          h(
            'div',
            { class: 'grid' },
            card('Why this score', reasons),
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
                ['Injection shown / followed', sig.injectionShown + ' / ' + sig.injectionFollowed],
              ]),
            ),
          ),
          card('Captured submissions', captures),
          card('Canaries issued (' + d.canaries.length + ')', canaries),
          card('Timeline (' + s.requests.length + ' most recent)', timeline),
        );
      })
      .catch(function (e) {
        setMain(h('p', { class: 'error', text: 'Failed to load session: ' + e.message }));
      });
  }

  function lookupView(text) {
    setMain(h('p', { class: 'muted', text: 'Looking up…' }));
    api('canary/check', { method: 'POST', body: text })
      .then(function (r) {
        setMain(
          h('p', null, h('a', { href: '#/', text: '← All sessions' })),
          h('h1', {
            text: r.found ? 'Found ' + r.found + ' canary token(s)' : 'No canary tokens found',
          }),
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
                : h('p', { class: 'muted', text: 'Session no longer stored (tag ' + x.tag + ').' }),
            );
          }),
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
    loadStats();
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
