'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

var status = rpc.declare({ object: 'nx-connect-install', method: 'status', expect: { '': {} } });
var install = rpc.declare({ object: 'nx-connect-install', method: 'install', expect: { '': {} } });
var messages = {
	idle: _('Готов к установке'),
	queued: _('Запуск установки…'),
	running: _('Идёт установка…'),
	installed: _('NX Connect установлен. Подтвердите заявку устройства на BPI в разделе «Заявки».'),
	interrupted: _('Установка была прервана. Можно повторить.'),
	error: _('Установка завершилась ошибкой. Подробности ниже.')
};

return view.extend({
	load: function() { return status(); },
	render: function(initial) {
		var line = E('p', { 'aria-live': 'polite' });
		var log = E('pre', { 'style': 'white-space:pre-wrap;overflow-wrap:anywhere' });
		var busy = false;
		var button = E('button', { 'class': 'btn cbi-button-action important', 'type': 'button',
			'click': function() {
				if (busy || button.disabled) return;
				busy = true;
				button.disabled = true;
				return install().then(update).catch(function(e) {
					ui.addNotification(null, E('p', e.message));
				}).finally(function() { busy = false; return status().then(update); });
			}
		}, [ _('Установить NX Connect') ]);
		var canWrite = L.hasViewPermission();
		function update(result) {
			line.textContent = messages[result.state] || _('Не удалось определить состояние установки.');
			log.textContent = result.log || '';
			log.hidden = !log.textContent;
			button.disabled = busy || !canWrite || ['idle', 'error', 'interrupted'].indexOf(result.state) < 0;
			button.textContent = ['error', 'interrupted'].indexOf(result.state) >= 0 ? _('Повторить установку') : _('Установить NX Connect');
		}
		update(initial);
		poll.add(function() { return status().then(update); }, 3);
		return E('div', {}, [ E('h2', _('Установка NX Connect')), line, button, log ]);
	},
	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
