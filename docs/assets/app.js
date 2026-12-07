/* aic docs — 체험 뷰어
   demo.json(실제 aic 실행 결과)을 읽어 파일 목록·상세·베이스라인 비교를 그린다.
   데이터를 못 읽으면(예: file:// 로 열기) 정직하게 안내만 하고 페이지는 그대로 둔다. */

(function () {
  "use strict";

  var STATUS_LABEL = {
    intact: "intact",
    suspicious: "suspicious",
    corrupted: "corrupted",
    empty: "empty",
    unknown: "unknown",
  };
  var STATUS_KO = {
    intact: "정상",
    suspicious: "의심",
    corrupted: "손상",
    empty: "빈 파일",
    unknown: "미판별",
  };
  var CHANGE_KO = {
    added: "추가",
    removed: "삭제",
    modified: "변경",
    moved: "이동",
  };

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }

  function bytes(n) {
    if (n === 0) return "0 B";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / 1024 / 1024).toFixed(2) + " MB";
  }

  function statusNode(status) {
    var wrap = el("span", "st st--" + status);
    wrap.appendChild(el("span", "dot-st"));
    wrap.appendChild(el("span", "", STATUS_LABEL[status] || status));
    return wrap;
  }

  var state = { data: null, filter: "all", selected: null };

  function countBy(files, key) {
    var acc = {};
    files.forEach(function (f) {
      var v = f[key];
      acc[v] = (acc[v] || 0) + 1;
    });
    return acc;
  }

  function renderFilters() {
    var host = document.getElementById("filters");
    if (!host || !state.data) return;
    var counts = countBy(state.data.files, "file_status");
    var order = ["all", "corrupted", "suspicious", "intact", "empty"];
    host.textContent = "";
    order.forEach(function (key) {
      if (key !== "all" && !counts[key]) return;
      var b = el("button", "chip");
      b.type = "button";
      b.setAttribute("aria-pressed", String(state.filter === key));
      b.appendChild(el("span", "", key === "all" ? "전체" : STATUS_KO[key] || key));
      b.appendChild(el("span", "n", key === "all" ? state.data.files.length : counts[key]));
      b.addEventListener("click", function () {
        state.filter = key;
        renderFilters();
        renderList();
      });
      host.appendChild(b);
    });
  }

  function renderList() {
    var host = document.getElementById("filelist");
    if (!host || !state.data) return;
    host.textContent = "";
    var files = state.data.files.filter(function (f) {
      return state.filter === "all" || f.file_status === state.filter;
    });
    files.forEach(function (f) {
      var li = el("li");
      var b = el("button");
      b.type = "button";
      b.setAttribute("aria-current", String(state.selected === f.filename));
      b.appendChild(statusNode(f.file_status));
      b.appendChild(el("span", "name", f.filename));
      b.appendChild(el("span", "size", bytes(f.size_bytes)));
      b.addEventListener("click", function () {
        state.selected = f.filename;
        renderList();
        renderDetail(f);
      });
      li.appendChild(b);
      host.appendChild(li);
    });
    if (!files.length) {
      host.appendChild(el("li", "detail__type", "해당 상태의 파일이 없습니다."));
    }
  }

  function renderDetail(f) {
    var host = document.getElementById("detail");
    if (!host) return;
    host.textContent = "";

    var head = el("div", "detail__head");
    head.appendChild(el("h3", "detail__name", f.filename));
    head.appendChild(statusNode(f.file_status));
    var type = el("span", "detail__type", f.detected_label + " · " + (f.detected_description || ""));
    head.appendChild(type);
    host.appendChild(head);

    var dl = el("dl", "kv");
    function row(k, v) {
      dl.appendChild(el("dt", "", k));
      dl.appendChild(el("dd", "", v));
    }
    row("선언 확장자", "." + (f.declared_extension || "—"));
    row("감지 형식", f.detected_label + (f.extension_match ? " (일치)" : " (불일치)"));
    row("판별 신뢰도", (Math.round((f.detection_score || 0) * 100)) + "%");
    row("파일 크기", bytes(f.size_bytes));
    row("내용 검사", f.content_status);
    row("SHA-256", f.sha256_short ? f.sha256_short + "…" : "—");
    var metaKeys = Object.keys(f.metadata || {});
    metaKeys.slice(0, 4).forEach(function (k) {
      var v = f.metadata[k];
      row(k, typeof v === "object" ? JSON.stringify(v) : String(v));
    });
    host.appendChild(dl);

    var ul = el("ul", "issues");
    (f.errors || []).forEach(function (e) {
      ul.appendChild(el("li", "err", e));
    });
    (f.warnings || []).forEach(function (w) {
      ul.appendChild(el("li", "warn", w));
    });
    if (!(f.errors || []).length && !(f.warnings || []).length) {
      ul.appendChild(el("li", "ok", "구조·헤더·콘텐츠 검사에서 문제가 발견되지 않았습니다."));
    }
    host.appendChild(ul);
  }

  function renderDiff() {
    var host = document.getElementById("diffrows");
    var meta = document.getElementById("diffmeta");
    if (!host || !state.data || !state.data.baseline_diff) return;
    var changes = state.data.baseline_diff.changes || [];
    var by = state.data.baseline_diff.by_type || {};
    if (meta) {
      meta.textContent = changes.length
        ? "변경 " + (by.modified || 0) + " · 추가 " + (by.added || 0) +
          " · 삭제 " + (by.removed || 0) + " · 이동 " + (by.moved || 0)
        : "베이스라인과 동일합니다.";
    }
    host.textContent = "";
    changes.forEach(function (c) {
      var li = el("li");
      li.appendChild(el("span", "tag tag--" + c.change_type, CHANGE_KO[c.change_type] || c.change_type));
      li.appendChild(el("span", "diff__name", c.filename));
      li.appendChild(el("span", "diff__sev", c.severity));
      host.appendChild(li);
    });
  }

  function renderSummary() {
    var host = document.getElementById("demo-badge");
    if (host && state.data) {
      host.textContent = "실측 " + state.data.summary.total_files + "건 · " +
        state.data.generated_at.replace("T", " ");
      host.classList.add("is-live");
    }
    var env = document.getElementById("demo-env");
    if (env && state.data) {
      var e = state.data.environment;
      env.textContent = "이 데이터는 aic v" + state.data.version + " (" + e.python + ") 로 방금 생성했습니다 · " +
        "Magika " + (e.magika ? "사용" : "미설치 — 시그니처 판별로 대체") +
        " · pypdf " + (e.pypdf ? "사용" : "미설치") +
        " · Pillow " + (e.pillow ? "사용" : "미설치");
    }
  }

  function boot(data) {
    state.data = data;
    state.selected = data.files.length ? data.files[0].filename : null;
    renderFilters();
    renderList();
    renderDiff();
    renderSummary();
    if (state.selected) {
      var f = data.files.filter(function (x) { return x.filename === state.selected; })[0];
      if (f) renderDetail(f);
    }
  }

  function fail() {
    var host = document.getElementById("detail");
    if (!host) return;
    host.textContent = "";
    var p = el("p", "detail__type", "체험 데이터를 불러오지 못했습니다. 이 화면은 docs/data/demo.json 을 읽습니다 — " +
      "저장소에서 `python scripts/build_demo_data.py` 로 다시 만들 수 있습니다.");
    host.appendChild(p);
    var badge = document.getElementById("demo-badge");
    if (badge) badge.textContent = "데이터 없음";
  }

  document.addEventListener("DOMContentLoaded", function () {
    var y = document.getElementById("year");
    if (y) y.textContent = String(new Date().getFullYear());

    fetch("data/demo.json", { cache: "no-store" })
      .then(function (r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(boot)
      .catch(fail);
  });
})();
