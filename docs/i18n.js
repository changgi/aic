/*!
 * KO/EN bilingual switch — dictionary overlay, zero network requests.
 *
 *   <script src="i18n.js" data-theme="light" data-slot=".topbar__inner" defer></script>
 *
 * Reads ?lang=en · writes <html lang="en" data-lang="en"> so hub-nav.js follows.
 * The KO/EN control sits in the page header (data-slot) and falls back to a fixed pill.
 * Dictionary keys are Korean strings exactly as rendered; values are the English edition.
 * Inline markup (<em>, <b>, <a>) is allowed in values.
 */
(function () {
  'use strict';

  var DICT = {
"# 1. 설치 (CLI만 필요하면 기본 설치)": "# 1. install (plain install is enough for the CLI)",
"# 2. 단일 파일 검사": "# 2. check a single file",
"# 3. 폴더 일괄 + 결재용 리포트": "# 3. whole folder + sign-off report",
"# 4. 베이스라인 저장 → 다음 달 비교": "# 4. save a baseline → compare next month",
"%%EOF 마커가 마지막 1KB에 없음 — 잘림 의심": "no %%EOF marker in the last 1 KB — likely truncated",
"%PDF 헤더 · %%EOF · pypdf 페이지 순회": "%PDF header · %%EOF · pypdf page walk",
"./2026년_이관기록": "./2026_transfer-records",
"./공문001.pdf": "./official-letter-001.pdf",
"./이관기록": "./transfer-records",
"0바이트 파일은 해시가 없어 베이스라인에서 제외되므로, 아래 비교에서 “추가”로 나타날 수 있습니다.": "Zero-byte files carry no hash, so they are left out of the baseline and may appear as “added” in the comparison below.",
"0원": "$0",
"<1초": "<1 s",
"AI에게 “기록물 점검”을 시키는 방법까지 들어 있습니다": "Including how to put an AI on records inspection",
"CRC 오류, 잘린 아카이브": "CRC errors, truncated archive",
"Claude Desktop·Claude Code에 aic MCP 서버를 붙이고, 자연어로 검사·비교를 호출하는 설정법.": "How to attach the aic MCP server to Claude Desktop and Claude Code and call checks and comparisons in plain language.",
"JSON은 시스템 연계용, CSV는 엑셀 검토용, 콘솔 요약은 보고용으로 나눠 씁니다.": "JSON for system integration, CSV for review in Excel, the console summary for reporting.",
"MCP 연결 스킬": "MCP connection skill",
"OLE(CFB) 시그니처 + olefile": "OLE (CFB) signature + olefile",
"PDF 파싱 실패: Stream has ended unexpectedly": "PDF parse failed: stream has ended unexpectedly",
"Pillow 디코드 + 시그니처 대조": "Pillow decode + signature match",
"SHA-256 스냅샷을 저장해 두고, 다음 검사에서 변경·추가·삭제·이동을 구분해 냅니다.": "Stores a SHA-256 snapshot and, on the next run, separates changed, added, removed and moved files.",
"UTF-8/CP949 판별, XML·JSON 파싱": "UTF-8/CP949 detection, XML · JSON parsing",
"ZIP 구조 + XML 파싱": "ZIP structure + XML parsing",
"aic 홈": "aic home",
"aic는 기록물 폴더를 한 번에 훑어 형식 분류 · 확장자 위장 · 형식별 심층 손상 · 변조 시계열을 한 장의 리포트로 남깁니다. 클라우드도, API 키도 필요 없습니다. 폐쇄망 PC에서 그대로 돕니다.": "aic sweeps a records folder in one pass and leaves <b>format classification, extension disguise, per-format deep damage and a tamper timeline</b> on a single report. No cloud, no API key — it runs as-is on an air-gapped PC.",
"ffprobe(있으면) + 시그니처": "ffprobe (when present) + signature",
"pdf (일치)": "pdf (match)",
"testzip() 전수 검사": "full testzip() sweep",
"가 표본 폴더를 만들고 aic를 실제로 돌려 저장한 JSON을 읽어 그립니다. 상태 칩을 눌러 거르고, 파일을 눌러 검사 근거를 보세요.": "built a sample folder, ran aic for real, and the page draws the JSON it saved. Click a status chip to filter, or a file to see the evidence.",
"감지 형식": "Detected format",
"같은 폴더를 주기적으로 검사하면 변조·삭제·이동이 “언제 생겼는지” 남습니다.": "Re-check the same folder on a schedule and every tamper, deletion or move keeps the date it happened.",
"건": " files",
"검사 방법": "How it checks",
"검사 소요": "Run time",
"검사 항목": "What it checks",
"검사한 파일 목록": "Checked files",
"결재에 바로 붙는 출력": "Output you can attach to sign-off",
"구형 한글·오피스 파일 손상": "damaged legacy HWP and Office files",
"기록관리 실무 도구 · Python 3.10+ · MIT": "Records-management field tool · Python 3.10+ · MIT",
"깨진 기록물을, 결재 전에 잡아냅니다.": "Broken records,<br><em>caught before sign-off.</em>",
"내용 검사": "Content checks",
"내용 시그니처(또는 Magika)로 실제 형식을 판별하고, 선언 확장자와 대조해 위장을 표시합니다.": "Identifies the real format from the content signature (or Magika) and flags a disguise when it disagrees with the declared extension.",
"단일 패스 IO — 해시·헤더·트레일러를 한 번의 읽기로 모아 대용량 기록물에서도 IO를 아낍니다.": "Single-pass I/O — hash, header and trailer are gathered in one read, saving I/O on large records.",
"동작 방식": "How it works",
"디코드 실패, 확장자 위장, 0바이트": "decode failure, disguised extension, zero bytes",
"미판별": "Unidentified",
"바깥 링크": "External link",
"베이스라인": "Baseline",
"베이스라인 관리 스킬": "Baseline management skill",
"베이스라인 변경": "Baseline changes",
"베이스라인 비교": "Baseline comparison",
"변경": "changed",
"보고": "Report",
"분기 스냅샷 저장, 변경 3분류(변조·삭제·추가) 판정, 알림 기준까지 정한 운영 절차.": "An operating procedure covering quarterly snapshots, the three change classes (tamper, deletion, addition) and alert thresholds.",
"분류": "Classify",
"빈 파일": "Empty",
"삭제": "removed",
"상태 필터": "Status filter",
"새로들어온기록.txt": "new_record.txt",
"선언 확장자": "Declared extension",
"설치·실행 명령": "Install & run",
"설치는 한 줄, 검사도 한 줄": "One line to install, one line to check",
"손상": "Corrupt",
"손상·의심 검출": "Corrupt or suspicious",
"송창기": "Song Chang-gi",
"스킬": "Skills",
"스킬·하네스": "Skills & harness",
"시계열 추적": "Tracking over time",
"실측 결과 보기": "See the measured output",
"실행 표면 (CLI·REST·MCP·Docker)": "run surfaces (CLI · REST · MCP · Docker)",
"심층 검사": "Deep check",
"아래 화면은 지어낸 예시가 아니라": "The screen below is not a mock-up:",
"아래 화면은 지어낸 예시가 아니라 scripts/build_demo_data.py가 표본 폴더를 만들고 aic를 실제로 돌려 저장한 JSON을 읽어 그립니다. 상태 칩을 눌러 거르고, 파일을 눌러 검사 근거를 보세요.": "The screen below is not a mock-up: <code>scripts/build_demo_data.py</code> built a sample folder, ran aic for real, and the page draws the JSON it saved. Click a status chip to filter, or a file to see the evidence.",
"알림": "Alerts",
"외부 API 비용": "external API cost",
"외부 전송이 없고, 선택 의존성이 없어도 핵심 검사가 동작합니다. Docker 이미지도 포함됩니다.": "Nothing leaves the machine, the core checks work without optional dependencies, and a Docker image is included.",
"의심": "Suspicious",
"이 데이터는 aic v2.0.0 (3.12.16) 로 방금 생성했습니다 · Magika 미설치 — 시그니처 판별로 대체 · pypdf 사용 · Pillow 사용": "Generated just now with aic v2.0.0 (3.12.16) · Magika not installed — signature sniffing instead · pypdf · Pillow",
"이관 기록물 점검 스킬": "Transfer-records audit skill",
"이동": "moved",
"이슈": "Issues",
"인코딩 깨짐, 구조 오류": "broken encoding, structural errors",
"자동 테스트": "automated tests",
"잡아내는 것": "What it catches",
"재생 불가 미디어, 컨테이너 손상": "unplayable media, damaged container",
"저장소": "Repository",
"저장소에는 도구만이 아니라, 에이전트가 같은 절차로 일하게 만드는 스킬과 품질 게이트가 함께 있습니다.": "The repository carries not only the tool but the skills and quality gates that make an agent follow the same procedure.",
"전송 중 잘림, 페이지 트리 손상, 헤더 소실": "truncation in transit, broken page tree, missing header",
"전체": "All",
"정상": "Intact",
"주요 메뉴": "Main menu",
"중앙 디렉토리 손상, 깨진 XML, OOXML 위장": "broken central directory, malformed XML, OOXML disguise",
"체험": "Demo",
"초": " s",
"추가": "added",
"치명 변경이 감지되면 네이버 SENS SMS로 담당자에게 통보할 수 있습니다(선택).": "On a critical change it can text the owner through NAVER SENS SMS (optional).",
"콘솔 요약, JSON·CSV 리포트, REST API, MCP 도구, SMS 알림까지 같은 결과를 여러 표면으로 냅니다.": "Console summary, JSON and CSV reports, REST API, MCP tools and SMS alerts — the same result on several surfaces.",
"파일 크기": "File size",
"판별 신뢰도": "Detection confidence",
"폐쇄망 전제": "Built for air-gapped PCs",
"폴더를 받아 검사 → 상태 분류 → 결재용 요약·CSV까지 한 절차로 수행하게 하는 SKILL.md.": "A SKILL.md that takes a folder through checking, status classification and a sign-off summary with CSV in one procedure.",
"표본 12건, 실제 aic 출력 그대로": "12 sample records, aic's real output",
"표본 검사 결과에서 이어가기": "pick up from the sample results",
"표본 기록물": "Sample records",
"한 번 읽고, 네 번 판단합니다": "One read, four judgements",
"한글 문서 컨테이너 손상": "damaged HWP container",
"형식": "Format",
"형식마다 다른 방식으로 봅니다": "Each format gets its own inspection",
"형식별 검사 규칙": "per-format check rules",
"형식별 심층 검사 항목 (선택 의존성이 없으면 해당 검사는 자동 생략되고, 생략 사실이 리포트에 남습니다)": "Per-format deep checks (a check is skipped automatically when its optional dependency is absent, and the report records it)",
"형식별 파서를 돌려 헤더·구조·페이지·디코드를 확인하고, 오류와 경고를 한도 내에서 기록합니다.": "Runs the format's parser to verify header, structure, pages and decoding, recording errors and warnings up to a limit.",
"확장자만 보는 검사는 위장 파일을 놓칩니다. aic는 내용 시그니처로 형식을 먼저 판별한 뒤, 형식별로 실제 파서를 돌려 “열리지 않는 파일”을 찾습니다.": "A check that reads only the extension misses disguised files. aic identifies the real format from the content signature first, then runs each format's own parser to find the files that will not open.",
"📄 PDF 쪽수·OCR 분석 ↗": "📄 PDF page count & OCR ↗",
"📝 처리방침 개정 대조 ↗": "📝 Privacy-policy redline ↗",
"🔗 이어서": "🔗 Continue"
};
  var RULES = [["실측 (\\d+)건", "g", "measured $1 files"], ["^(\\d+)건$", "g", "$1 files"], ["변경 (\\d+)", "g", "changed $1"], ["추가 (\\d+)", "g", "added $1"], ["삭제 (\\d+)", "g", "removed $1"], ["이동 (\\d+)", "g", "moved $1"], ["이어받은 질의 “([^”]*)”", "g", "Carried query “$1”"], ["지금 “([^”]*)”", "g", "now “$1”"], ["표본 기록물 중 “([^”]*)”를 찾아 열었습니다\\.", "g", "Opened the sample record “$1”."], ["표본 (\\d+)건에는 “([^”]*)”가 없습니다 — 파일 이름 조각으로 다시 넘겨 보세요\\.", "g", "No sample among the $1 matches “$2” — try a fragment of the file name."]];
  var TITLE_EN = "aic — Archive Integrity Checker | Broken records caught before sign-off";
  var META_EN = {"description": "aic checks a public body's records folder in one pass — format classification, extension disguise, per-format deep damage, baseline tamper tracking, MCP and a REST API, in a Python tool that runs air-gapped.", "og:title": "aic — Archive Integrity Checker", "og:description": "From format classification to a tamper timeline. See the measured results for 12 sample records right in the browser."};
  var SITE_CSS = "";

  var KO = /[\uac00-\ud7af]/;
  var KO_G = /[\uac00-\ud7af]/g;
  var script = document.currentScript || document.querySelector('script[src*="i18n.js"]');
  var ds = (script && script.dataset) || {};
  var theme = ds.theme || 'light';
  var slotSel = ds.slot || '';

  var params;
  try { params = new URLSearchParams(location.search); } catch (e) { params = null; }

  /* ── 접속 환경 자동 언어 (2026-12-08) ──────────────────────────────────────
     우선순위: ① ?lang=ko|en  ② KO|EN 을 직접 눌러 저장한 localStorage  ③ 자동 판별.
     시간대가 Asia/Seoul 이거나 브라우저 언어가 ko* 이면 한국어, 그 외(해외 시간대 +
     비한국어 브라우저)면 영어. 외부 네트워크 요청 없음 — Intl·localStorage 만 쓴다. */
  var LKEY = 'ls-lang:' + (location.pathname.split('/')[1] || 'root');
  var qLang = '', savedLang = '';
  try { qLang = String((params && params.get('lang')) || '').toLowerCase(); } catch (e) { qLang = ''; }
  try { savedLang = String(localStorage.getItem(LKEY) || '').toLowerCase(); } catch (e) { savedLang = ''; }

  function autoLang() {
    try {
      var tz = '';
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { tz = ''; }
      var nl = ((navigator.languages && navigator.languages[0]) || navigator.language || '').toLowerCase();
      if (tz === 'Asia/Seoul' || nl.indexOf('ko') === 0) return 'ko';
    } catch (e) { /* noop */ }
    return 'en';
  }

  var LANG = (qLang === 'ko' || qLang === 'en') ? qLang
           : (savedLang === 'ko' || savedLang === 'en') ? savedLang
           : autoLang();
  var isEN = LANG === 'en';

  /* 자동으로 정한 언어도 주소에 반영한다 — 일부 앱 스크립트가 ?lang= 을 직접 읽어
     데이터 라벨·영문 스냅샷을 고르기 때문(예: regional-balance-finder·semi-dashboard).
     방문 기록을 늘리지 않도록 replaceState 로만 바꾼다. */
  if (!qLang) {
    try {
      var u0 = new URL(location.href);
      u0.searchParams.set('lang', LANG);
      history.replaceState(null, '', u0.pathname + (u0.search || '') + u0.hash);
    } catch (e) { /* noop */ }
  }

  /* KO|EN 을 직접 누르면 그 선택을 저장한다 — 해외에서도 한국어로 고정되고 다음 방문에도 유지된다 */
  document.addEventListener('click', function (ev) {
    var a = ev.target && ev.target.closest ? ev.target.closest('.ls a[lang], #lang-switch a[lang]') : null;
    if (!a) return;
    var v = String(a.getAttribute('hreflang') || a.getAttribute('lang') || '').toLowerCase();
    if (v !== 'ko' && v !== 'en') return;
    try { localStorage.setItem(LKEY, v); } catch (e) { /* noop */ }
  }, true);

  function norm(s) { return String(s == null ? '' : s).replace(/\s+/g, ' ').trim(); }

  function lookup(s) {
    var k = norm(s);
    if (!k || !KO.test(k)) return null;
    return Object.prototype.hasOwnProperty.call(DICT, k) ? DICT[k] : null;
  }

  /* Dynamic strings (counts, dates, numbers) — an ordered rule list per site. */
  /* 억원 → KRW with a readable magnitude (437억원 → KRW 43.7bn, 74,000억원 → KRW 7.4tn). */
  function eok(n) {
    if (!isFinite(n)) return null;
    var v, u;
    if (n >= 10000) { v = n / 10000; u = 'tn'; }
    else if (n >= 10) { v = n / 10; u = 'bn'; }
    else { v = n * 100; u = 'm'; }
    var d = v >= 100 ? 0 : 1;
    return 'KRW ' + v.toFixed(d).replace(/\.0$/, '') + u;
  }

  function ruleify(s) {
    if (!KO.test(s)) return null;
    var out = s;
    for (var i = 0; i < RULES.length; i++) {
      var r = RULES[i], fmt = r[3] || '';
      try {
        if (fmt === 'eok') {
          out = out.replace(new RegExp(r[0], r[1] || 'g'), function (m, g1) {
            var t = eok(parseFloat(String(g1).replace(/,/g, '')));
            return t == null ? m : t;
          });
        } else {
          out = out.replace(new RegExp(r[0], r[1] || 'g'), r[2]);
        }
      } catch (e) { /* noop */ }
    }
    /* Accept a partial rule pass when most of the Korean is gone — the echo of a
       user's own query (?q=진료기록부) legitimately stays in Korean. */
    if (out === s) return null;
    var before = (s.match(KO_G) || []).length, after = (out.match(KO_G) || []).length;
    return !after || after <= before * 0.4 ? out : null;
  }

  var ATTRS = ['placeholder', 'aria-label', 'title', 'alt', 'aria-description'];

  function applyAttrs(root) {
    var els = root.querySelectorAll('[placeholder],[aria-label],[title],[alt],[aria-description]');
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      for (var j = 0; j < ATTRS.length; j++) {
        var a = ATTRS[j], v = el.getAttribute(a);
        if (!v || !KO.test(v)) continue;
        var t = lookup(v) || ruleify(v);
        if (t != null) el.setAttribute(a, t);
      }
    }
  }

  /* A text node inside <pre>/<code> can hold several lines; translate line by line so the
     terminal layout and its indentation survive. */
  function applyLines(n) {
    var raw = n.nodeValue;
    if (raw.indexOf('\n') < 0) return null;
    var lines = raw.split('\n'), hit = false;
    for (var i = 0; i < lines.length; i++) {
      var m = lines[i].match(/^(\s*)([\s\S]*?)(\s*)$/);
      if (!m || !KO.test(m[2])) continue;
      var t = lookup(m[2]) || ruleify(m[2]);
      if (t != null) { lines[i] = m[1] + t + m[3]; hit = true; }
    }
    return hit ? lines.join('\n') : null;
  }

  function applyTextNodes(root) {
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
    var jobs = [], n, t, r;
    while ((n = walker.nextNode())) {
      if (!n.nodeValue || !KO.test(n.nodeValue)) continue;
      t = lookup(n.nodeValue);
      if (t != null) { jobs.push([n, t, 1]); continue; }
      var pl = applyLines(n);
      if (pl != null) { jobs.push([n, pl, 0]); continue; }
      r = ruleify(n.nodeValue);
      if (r != null) jobs.push([n, r, 0]);
    }
    for (var i = 0; i < jobs.length; i++) {
      if (!jobs[i][2]) { jobs[i][0].nodeValue = jobs[i][1]; continue; }
      var raw = jobs[i][0].nodeValue;
      var lead = (raw.match(/^\s*/) || [''])[0];
      var trail = (raw.match(/\s*$/) || [''])[0];
      jobs[i][0].nodeValue = lead + jobs[i][1] + trail;
    }
  }

  /* Block pass: a sentence split by inline markup (<b>, <br>, <em>) is matched whole.
     Interactive or media descendants are never replaced unless the EN edition carries
     its own <a> markup, so links, buttons, images and players keep working. */
  var BLOCK_SEL = 'h1,h2,h3,h4,h5,h6,p,li,td,th,summary,figcaption,dt,dd,blockquote,caption,label,div,strong,em,b,small';
  var GUARD = 'a,button,input,select,textarea,img,svg,video,iframe,audio,[role="button"],[onclick]';

  function applyBlocks(root) {
    var els = root.querySelectorAll(BLOCK_SEL);
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      if (!el.children.length) continue;
      if (!KO.test(el.textContent)) continue;
      var t = lookup(el.innerText) || lookup(el.textContent);
      if (t == null) continue;
      if (el.querySelector(GUARD) && t.indexOf('<a ') === -1 && t.indexOf('<button') === -1) continue;
      el.innerHTML = t; // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 정적 영문 번역 사전의 값(사용자 입력 아님)
    }
  }

  function setMeta() {
    if (!isEN) return;
    if (TITLE_EN && document.title !== TITLE_EN) document.title = TITLE_EN;
    for (var k in META_EN) {
      if (!Object.prototype.hasOwnProperty.call(META_EN, k)) continue;
      var el = document.querySelector('meta[name="' + k + '"],meta[property="' + k + '"]');
      if (el) el.setAttribute('content', META_EN[k]);
    }
  }

  function applyAll() {
    applyBlocks(document.body);
    applyTextNodes(document.body);
    applyAttrs(document.body);
    setMeta();
    document.documentElement.lang = 'en';
    document.documentElement.setAttribute('data-lang', 'en');
  }

  /* ── KO/EN control — header slot, fixed pill as fallback ─────────────────── */
  var CSS = '' +
    '.ls{--ls-line:rgba(127,127,127,.42);--ls-hover:rgba(127,127,127,.14);--ls-on:rgba(127,127,127,.20);' +
    '--ls-ink:#0f172a;color:var(--ls-ink);' +
    'display:inline-flex;align-items:center;gap:0;flex:0 0 auto;padding:2px;border:1px solid var(--ls-line);' +
    'border-radius:999px;font:800 12px/1 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Apple SD Gothic Neo","Malgun Gothic",sans-serif;' +
    'letter-spacing:.04em;vertical-align:middle}' +
    '.ls[data-ink="light"]{--ls-ink:#f5f7fa;--ls-line:rgba(255,255,255,.30);--ls-hover:rgba(255,255,255,.12);--ls-on:rgba(255,255,255,.18)}' +
    '.ls a{display:inline-flex;align-items:center;justify-content:center;min-width:44px;min-height:44px;padding:0 10px;' +
    'border-radius:999px;color:var(--ls-ink);text-decoration:none;transition:background-color .18s,color .18s}' +
    '.ls a:hover{background:var(--ls-hover)}' +
    '.ls a:focus-visible{outline:2px solid currentColor;outline-offset:2px}' +
    '.ls a[aria-current="true"]{background:var(--ls-on);text-decoration:underline;text-underline-offset:3px;text-decoration-thickness:2px}' +
    '.ls-sep{width:1px;height:14px;background:var(--ls-line)}' +
    '.ls .ls-d{display:contents}' +
    '.ls .ls-m{display:none}' +
    '@media (max-width:640px){.ls .ls-d{display:none}.ls .ls-m{display:inline-flex}}' +
    /* 좁은 화면: 헤더 흐름에서 빠져 왼쪽 아래에 떠 있는다 (사이트 내비가 세로로 접히지 않게).
       backdrop-filter 가 걸린 헤더 안에서는 position:fixed 의 기준이 헤더가 되므로 body 로 옮겨 단다. */
    '.ls[data-placed="float"]{position:fixed;left:12px;bottom:12px;z-index:2147483000;--ls-ink:#f8fafc;' +
    '--ls-line:rgba(255,255,255,.30);--ls-hover:rgba(255,255,255,.14);--ls-on:rgba(255,255,255,.20);' +
    'background:rgba(18,22,30,.86);-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);' +
    'box-shadow:0 6px 22px rgba(0,0,0,.28)}' +
    '#ls-fixed{position:fixed;left:12px;bottom:12px;z-index:2147483000;background:rgba(18,22,30,.82);' +
    'color:#f8fafc;-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);box-shadow:0 6px 22px rgba(0,0,0,.28)}' +
    '#ls-fixed[data-inv="1"]{background:rgba(255,255,255,.9);color:#0f172a}' +
    '@media print{.ls,#ls-fixed{display:none}}';

  function hrefFor(lang) {
    var u;
    try { u = new URL(location.href); } catch (e) { return lang === 'en' ? '?lang=en' : '?'; }
    /* KO 도 ?lang=ko 로 남긴다 — 해외 접속자가 링크를 복사·북마크해도 한국어로 고정된다 */
    u.searchParams.set('lang', lang === 'en' ? 'en' : 'ko');
    return u.pathname + (u.search || '') + u.hash;
  }

  function esc(s) { return String(s).replace(/"/g, '%22').replace(/</g, '%3C'); }

  function buildSwitch() {
    if (document.getElementById('ls-fixed') || document.querySelector('.ls')) return;
    var st = document.createElement('style');
    st.textContent = CSS + SITE_CSS;
    document.head.appendChild(st);

    var box = document.createElement('div');
    box.className = 'ls';
    box.setAttribute('data-ink', ds.ink || 'dark');
    box.setAttribute('role', 'group');
    box.setAttribute('aria-label', 'Language / 언어');
    box.innerHTML = // nextsast:ignore KR-GOV-KISA-1-04-XSS-001 — 언어 토글 링크(같은 페이지 주소만 만든다)
      '<span class="ls-d">' +
      '<a href="' + esc(hrefFor('ko')) + '" lang="ko" hreflang="ko"' + (isEN ? '' : ' aria-current="true"') + '>KO</a>' +
      '<span class="ls-sep" aria-hidden="true"></span>' +
      '<a href="' + esc(hrefFor('en')) + '" lang="en" hreflang="en"' + (isEN ? ' aria-current="true"' : '') + '>EN</a>' +
      '</span>' +
      '<a class="ls-m" href="' + esc(hrefFor(isEN ? 'ko' : 'en')) + '" lang="' + (isEN ? 'ko' : 'en') + '"' +
      ' hreflang="' + (isEN ? 'ko' : 'en') + '" aria-label="' + (isEN ? '한국어로 보기' : 'View in English') + '">' +
      (isEN ? 'KO' : 'EN') + '</a>';

    var host = null;
    if (slotSel) {
      try { host = document.querySelector(slotSel); } catch (e) { host = null; }
    }

    function narrow() {
      try { return window.matchMedia('(max-width:640px)').matches; } catch (e) { return false; }
    }
    function place() {
      if (!host) { box.id = 'ls-fixed'; box.setAttribute('data-placed', 'float'); document.body.appendChild(box); return; }
      var float = narrow();
      var target = float ? document.body : host;
      if (box.parentNode !== target) target.appendChild(box);
      box.setAttribute('data-placed', float ? 'float' : 'header');
    }
    place();
    if (window.matchMedia) {
      try {
        var mq = window.matchMedia('(max-width:640px)');
        if (mq.addEventListener) mq.addEventListener('change', place);
        else if (mq.addListener) mq.addListener(place);
      } catch (e) { /* noop */ }
    }
  }

  function start() {
    if (isEN) applyAll();
    buildSwitch();
    if (!isEN) return;
    // dynamic content (React views, hub-nav, tab panels) — re-apply as it appears
    var pending = false;
    var obs = new MutationObserver(function () {
      if (pending) return;
      pending = true;
      setTimeout(function () { pending = false; applyAll(); }, 60);
    });
    obs.observe(document.body, { childList: true, subtree: true, characterData: true });
  }

  function boot() {
    var delay = Number(ds.delay || 0);
    if (ds.when === 'load') setTimeout(start, delay || 150);
    else start();
  }
  if (document.readyState === 'complete') boot();
  else if (ds.when === 'load') window.addEventListener('load', boot);
  else if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
