'use strict';
'require view';
'require form';
'require rpc';

const hasAccess = rpc.declare({
	object: 'session',
	method: 'access',
	params: ['scope', 'object', 'function'],
	expect: { access: false }
});

function addControllerSettings(map) {
	const main = map.section(form.NamedSection, 'main', 'controller', _('Operating mode'));
	const mode = main.option(form.ListValue, 'mode', _('Mode'),
		_('Full runs the configured services and service WireGuard. Standby keeps only service WireGuard. Off stops both. The administrative WireGuard tunnel is separate.'));

	mode.value('full', _('Full'));
	mode.value('standby', _('Standby'));
	mode.value('off', _('Off'));
	mode.default = 'full';
	mode.rmempty = false;
}

function addBackupSettings(map) {
	const main = map.section(form.NamedSection, 'main', 'schedule', _('Backup schedule and storage'));
	main.uciconfig = 'nx_backup';
	let option;

	option = main.option(form.Flag, 'enabled', _('Enable scheduled backups'));
	option.default = '0';
	option.rmempty = false;

	option = main.option(form.ListValue, 'frequency', _('Frequency'));
	option.value('daily', _('Daily'));
	option.value('weekly', _('Weekly'));
	option.default = 'daily';
	option.rmempty = false;

	option = main.option(form.ListValue, 'weekday', _('Day of the week'));
	const days = [
		_('Sunday'), _('Monday'), _('Tuesday'), _('Wednesday'),
		_('Thursday'), _('Friday'), _('Saturday')
	];
	for (const [index, day] of days.entries())
		option.value(String(index), day);
	option.depends('frequency', 'weekly');
	option.default = '0';
	option.retain = true;
	option.rmempty = false;

	option = main.option(form.Value, 'time', _('Local time'),
		_('Enter the time in 24-hour HH:MM format.'));
	option.default = '03:00';
	option.rmempty = false;
	option.validate = function(sectionId, value) {
		return (value.length === 5 && /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(value)) ||
			_('Use HH:MM from 00:00 to 23:59.');
	};

	option = main.option(form.Value, 'mountpoint', _('Mount point'),
		_('Choose the exact mount point of a separate backup volume.'));
	option.default = '/mnt/nx-backup';
	option.rmempty = false;
	option.validate = function(sectionId, value) {
		if (!value.startsWith('/') || /[\u0000-\u001f\u007f]/.test(value))
			return _('Use an absolute mount point such as /mnt/nx-backup.');

		return value.slice(1).split('/').every(part => part && part !== '.' && part !== '..') ||
			_('Use the exact mount point without empty, dot or parent path components.');
	};

	option = main.option(form.Value, 'uuid', _('Filesystem UUID'),
		_('Use the backup volume UUID shown in System → Mount Points.'));
	option.validate = function(sectionId, value) {
		return !/[^A-Za-z0-9._-]/.test(value) ||
			_('Use letters, digits, periods, underscores and hyphens only.');
	};
}

return view.extend({
	async render() {
		const map = new form.Map('nx_controller', _('NX Controller'));
		map.chain('nx_backup');
		addControllerSettings(map);
		addBackupSettings(map);

		const [controllerWrite, backupWrite] = await Promise.all([
			hasAccess('uci', 'nx_controller', 'write'),
			hasAccess('uci', 'nx_backup', 'write')
		]);
		map.readonly = !controllerWrite || !backupWrite;
		return map.render();
	}
});
