// GUIDE yönetim paneli: yükleniyor ve bağlantı koptu durumları (yerel, dış kaynak yok).
(function () {
  "use strict";
  var loading = document.getElementById("yukleniyor");
  var offline = document.getElementById("baglanti");
  function setOffline(down) {
    if (offline) offline.hidden = !down;
    document.querySelectorAll("form button[type=submit]").forEach(function (b) {
      if (b.dataset.busy !== "1") b.disabled = down;
    });
  }
  document.addEventListener("submit", function (event) {
    if (!navigator.onLine) { event.preventDefault(); setOffline(true); return; }
    if (loading) loading.hidden = false;
    var main = document.getElementById("icerik");
    if (main) main.setAttribute("aria-busy", "true");
    var form = event.target;
    form.querySelectorAll("button[type=submit]").forEach(function (b) {
      b.dataset.busy = "1";
      b.dataset.label = b.textContent;
      b.textContent = "İşleniyor…";
      setTimeout(function () { b.disabled = true; }, 0);
    });
  });
  window.addEventListener("offline", function () { setOffline(true); });
  window.addEventListener("online", function () { setOffline(false); });
  window.addEventListener("pageshow", function () {
    if (loading) loading.hidden = true;
    document.querySelectorAll("button[data-busy='1']").forEach(function (b) {
      b.disabled = false; b.dataset.busy = ""; if (b.dataset.label) b.textContent = b.dataset.label;
    });
    setOffline(!navigator.onLine);
  });
})();
