// Restore the motion preference before first paint, mirroring the theme
// bootstrap: otherwise the first frame animates and then snaps off.
//
// It loads at the top of <body> because it writes `document.body.dataset.motion`
// — a `documentElement` script could not do that before the body exists.
(function () {
  try {
    if (localStorage.getItem('pigeon_motion') === 'off') {
      document.body.dataset.motion = 'off';
    }
  } catch (error) {
    // Storage unavailable: keep the default "on".
  }
})();
