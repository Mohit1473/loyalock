// Counts down a sign-in lockout and unfreezes the form when it lifts.
// This is a convenience for people only: the server refuses every attempt
// until the lock has expired, whatever the browser shows.
(function () {
  "use strict";
  var notice = document.getElementById("lockout");
  if (!notice) return;
  var clock = notice.querySelector(".countdown");
  var fields = document.querySelector("fieldset.sign-in");
  var ends = Date.now() + (parseInt(notice.dataset.seconds, 10) || 0) * 1000;

  function format(seconds) {
    var m = Math.floor(seconds / 60), s = seconds % 60;
    return m + ":" + (s < 10 ? "0" : "") + s;
  }

  function tick() {
    var left = Math.max(0, Math.ceil((ends - Date.now()) / 1000));
    if (left > 0) {
      clock.textContent = format(left);
      return;
    }
    clearInterval(timer);
    notice.textContent = "You can sign in again now.";
    notice.className = "flash flash-ok";
    notice.setAttribute("role", "status");
    if (fields) {
      fields.disabled = false;
      var first = fields.querySelector("input:not([type=hidden])");
      if (first) first.focus();
    }
  }

  var timer = setInterval(tick, 1000);
  tick();
})();
