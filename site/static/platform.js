// Highlights the visitor's system on the kvn download page: its card gets a
// "your system" badge, available files for it move to the top, and a note for
// iPhone and desktop visitors appears under the main button. Nothing is
// sent anywhere; the page works the same without this script.
(function () {
  "use strict";
  var ua = navigator.userAgent || "";
  var plat = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "";
  var os = null;
  if (/Android/i.test(ua)) {
    os = "android";
  } else if (/iPhone|iPad|iPod/.test(ua) || (/Mac/.test(plat) && navigator.maxTouchPoints > 1)) {
    os = "ios"; // iPadOS reports a Mac with a touch screen
  } else if (/Win/.test(plat) || /Windows/.test(ua)) {
    os = "windows";
  } else if (/Mac/.test(plat) || /Mac OS X/.test(ua)) {
    os = "macos";
  } else if (/Linux|X11|CrOS/.test(plat + " " + ua)) {
    os = "linux";
  }
  if (!os) {
    return;
  }
  // Cards of this system: the app, then the command line. The first gets
  // the badge; those with files move to the top of the list (a card that
  // is still in progress keeps its place).
  var order = {
    android: ["android"],
    ios: ["ios"],
    windows: ["windows", "cli"],
    macos: ["macos", "cli"],
    linux: ["cli"]
  }[os];
  var list = document.getElementById("cards");
  if (list) {
    for (var i = order.length - 1; i >= 0; i--) {
      var c = document.getElementById("card-" + order[i]);
      if (c && c.classList.contains("available")) {
        list.insertBefore(c, list.firstChild);
      }
    }
    var first = document.getElementById("card-" + order[0]);
    if (first) {
      first.classList.add("is-current");
      var here = first.querySelector(".here");
      if (here) {
        here.hidden = false;
      }
    }
    var cli = document.getElementById("card-cli");
    if (cli) {
      var files = cli.querySelectorAll(".file");
      for (var j = 0; j < files.length; j++) {
        if (files[j].getAttribute("data-os") === os) {
          files[j].classList.add("is-current");
        }
      }
    }
  }
  var notes = document.querySelectorAll("[data-for]");
  for (var k = 0; k < notes.length; k++) {
    if ((" " + notes[k].getAttribute("data-for") + " ").indexOf(" " + os + " ") >= 0) {
      notes[k].hidden = false;
    }
  }
})();
