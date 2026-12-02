(function () {
  'use strict';

  var messages = {
    'react.render': 'Star page failed to render',
    'browser.error': 'Star browser error',
    'browser.unhandled_rejection': 'Star browser task failed',
    'browser.resource_error': 'Star browser resource failed'
  };
  var pending = [];
  var timer = null;
  var maxPending = 10;
  var ttlMs = 5000;

  function send(item) {
    if (!window.Radar || typeof window.Radar.captureError !== 'function') return false;
    try {
      window.Radar.captureError({
        message: messages[item.type],
        type: item.type,
        handled: item.handled,
        severity: item.type === 'browser.resource_error' ? 'warning' : 'error'
      });
      return true;
    } catch (_) {
      return false;
    }
  }

  function flush() {
    timer = null;
    var now = Date.now();
    while (pending.length) {
      var item = pending.shift();
      if (item.expiresAt <= now) continue;
      if (!send(item)) {
        pending.unshift(item);
        break;
      }
    }
    if (pending.length) timer = window.setTimeout(flush, Math.min(100, Math.max(1, pending[0].expiresAt - Date.now())));
  }

  function captureError(type, handled) {
    if (!Object.prototype.hasOwnProperty.call(messages, type)) type = 'browser.error';
    var item = { type: type, handled: handled === true, expiresAt: Date.now() + ttlMs };
    if (send(item)) return;
    if (pending.length === maxPending) pending.shift();
    pending.push(item);
    if (timer === null) timer = window.setTimeout(flush, 100);
  }

  window.StarRadar = { captureError: captureError };
  window.addEventListener('error', function (event) {
    captureError(event.target && event.target !== window ? 'browser.resource_error' : 'browser.error', false);
  });
  window.addEventListener('unhandledrejection', function () {
    captureError('browser.unhandled_rejection', false);
  });
}());
