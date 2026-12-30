/* Judo Academy — cookie consent + consent-gated Metricool tracker.
   The tracker is loaded ONLY after the visitor clicks "Accept". Choice is remembered in localStorage. */
(function () {
  var KEY = 'ja_cookie_consent';
  var HASH = '2c2dd08e4b2174a4c388a8b7514dc890';

  function getChoice() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
  function setChoice(v) { try { localStorage.setItem(KEY, v); } catch (e) {} }

  function loadTracker() {
    if (window.__jaTrackerLoaded) return;
    window.__jaTrackerLoaded = true;
    var s = document.createElement('script');
    s.type = 'text/javascript';
    s.src = 'https://tracker.metricool.com/resources/be.js';
    s.onload = function () { try { window.beTracker.t({ hash: HASH }); } catch (e) {} };
    document.getElementsByTagName('head')[0].appendChild(s);
  }

  function removeBanner() {
    var b = document.getElementById('ja-cookie-banner');
    if (b && b.parentNode) b.parentNode.removeChild(b);
  }

  function showBanner() {
    if (document.getElementById('ja-cookie-banner')) return;
    var b = document.createElement('div');
    b.id = 'ja-cookie-banner';
    b.setAttribute('role', 'dialog');
    b.setAttribute('aria-label', 'Cookie consent');
    b.style.cssText = 'position:fixed;left:12px;right:12px;bottom:12px;z-index:99999;max-width:720px;margin:0 auto;' +
      'background:#151D2E;color:#EDEFF3;border:1px solid rgba(212,168,51,.35);border-radius:12px;padding:14px 16px;' +
      'box-shadow:0 8px 30px rgba(0,0,0,.5);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;' +
      'display:flex;gap:12px;align-items:center;flex-wrap:wrap;';
    b.innerHTML =
      '<div style="flex:1;min-width:220px;">We use cookies for anonymous website analytics to understand which pages are useful. ' +
      'See our <a href="/privacy.html" style="color:#F0C84A;">Privacy Policy</a>.</div>' +
      '<div style="display:flex;gap:8px;">' +
      '<button id="ja-cookie-decline" style="padding:8px 14px;border-radius:8px;border:1px solid rgba(212,168,51,.35);background:transparent;color:#EDEFF3;font-size:13px;cursor:pointer;">Decline</button>' +
      '<button id="ja-cookie-accept" style="padding:8px 16px;border-radius:8px;border:none;background:#D4A833;color:#1a1400;font-weight:600;font-size:13px;cursor:pointer;">Accept</button>' +
      '</div>';
    document.body.appendChild(b);
    document.getElementById('ja-cookie-accept').onclick = function () { setChoice('accepted'); removeBanner(); loadTracker(); };
    document.getElementById('ja-cookie-decline').onclick = function () { setChoice('declined'); removeBanner(); };
  }

  // Lets a page link ("Cookie settings") re-open the banner: onclick="jaCookieSettings()"
  window.jaCookieSettings = function () { try { localStorage.removeItem(KEY); } catch (e) {} showBanner(); };

  function init() {
    var c = getChoice();
    if (c === 'accepted') loadTracker();
    else if (c !== 'declined') showBanner();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
