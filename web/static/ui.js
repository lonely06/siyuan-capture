// 悬浮通知弹窗（Toast）渐进增强交互：零内联脚本，符合 script-src 'self' CSP。
(function () {
  "use strict";

  // 清除地址栏中的瞬态闪现参数（?ok= / ?err=），防止 F5 刷新页面重复弹窗。
  try {
    var url = new URL(window.location.href);
    if (url.searchParams.has("ok") || url.searchParams.has("err")) {
      url.searchParams.delete("ok");
      url.searchParams.delete("err");
      var clean = url.pathname + (url.searchParams.toString() ? "?" + url.searchParams.toString() : "") + url.hash;
      window.history.replaceState(null, "", clean);
    }
  } catch (_) {}

  var storagePrefix = "syc_toast_dismissed:";

  function dismissToast(el, persist) {
    if (!el || el.classList.contains("toast-leaving")) {
      return;
    }
    var key = el.getAttribute("data-toast-key");
    if (persist && key) {
      try {
        window.sessionStorage.setItem(storagePrefix + key, "1");
      } catch (_) {}
    }
    el.classList.add("toast-leaving");
    window.setTimeout(function () {
      if (el.parentNode) {
        el.parentNode.removeChild(el);
      }
    }, 200);
  }

  var toasts = document.querySelectorAll(".toast-viewport .toast");
  for (var i = 0; i < toasts.length; i++) {
    (function (toast) {
      var key = toast.getAttribute("data-toast-key");
      if (key) {
        try {
          if (window.sessionStorage.getItem(storagePrefix + key) === "1") {
            toast.remove();
            return;
          }
        } catch (_) {}
      }

      var closeInput = toast.querySelector(".toast-dismiss");
      if (closeInput) {
        closeInput.addEventListener("change", function () {
          dismissToast(toast, true);
        });
      }

      if (toast.classList.contains("toast-autohide")) {
        var remaining = 4200;
        var startedAt = Date.now();
        var timer = null;

        var startTimer = function () {
          startedAt = Date.now();
          timer = window.setTimeout(function () {
            dismissToast(toast, false);
          }, remaining);
        };

        var pauseTimer = function () {
          if (timer !== null) {
            window.clearTimeout(timer);
            timer = null;
            remaining = Math.max(400, remaining - (Date.now() - startedAt));
          }
        };

        toast.addEventListener("mouseenter", pauseTimer);
        toast.addEventListener("mouseleave", startTimer);
        toast.addEventListener("focusin", pauseTimer);
        toast.addEventListener("focusout", startTimer);
        startTimer();
      }
    })(toasts[i]);
  }

  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape") {
      return;
    }
    var active = document.querySelector(".toast-viewport .toast:not(.toast-leaving)");
    if (active) {
      dismissToast(active, true);
    }
  });
})();
