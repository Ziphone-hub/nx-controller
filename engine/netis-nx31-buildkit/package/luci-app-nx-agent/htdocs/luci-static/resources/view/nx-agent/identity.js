'use strict';
'require dom';
'require rpc';
'require ui';
'require view';

const callStatus = rpc.declare({
	object: 'nx-agent',
	method: 'status',
	expect: { '': {} },
	reject: true
});

const callInitKey = rpc.declare({
	object: 'nx-agent',
	method: 'init_key',
	expect: { '': {} },
	reject: true
});

const callPublicKey = rpc.declare({
	object: 'nx-agent',
	method: 'public_key',
	expect: { '': {} },
	reject: true
});

const callConfigure = rpc.declare({
	object: 'nx-agent',
	method: 'configure',
	params: ['enabled', 'controller_url'],
	expect: { '': {} },
	reject: true
});

const callRequestRegistration = rpc.declare({
	object: 'nx-agent',
	method: 'request-registration',
	expect: { '': {} },
	reject: true
});

async function readIdentity() {
	let status;

	try {
		status = await callStatus();
	} catch (error) {
		return { enabled: null, identity: 'unavailable' };
	}

	if (typeof status?.enabled !== 'boolean')
		return { enabled: null, identity: 'unavailable' };

	const identity = {
		enabled: status.enabled,
		identity: ['missing', 'ready', 'invalid'].includes(status.identity) ? status.identity : 'unavailable',
		registration: status.registration,
		registrationError: status.registration_error,
		discovery: status.discovery === true,
		address: typeof status.address === 'string' && /^\d{1,3}(\.\d{1,3}){3}$/.test(status.address)
			? status.address : null,
		controllerUrl: typeof status.controller_url === 'string' ? status.controller_url : '',
		tokenConfigured: status.token_configured === true
	};
	if (identity.identity !== 'ready')
		return identity;

	try {
		const result = await callPublicKey();
		if (typeof result?.public_key === 'string' &&
		    /^[A-Za-z0-9+/]{43}=$/.test(result.public_key))
			identity.publicKey = result.public_key;
	} catch (error) {
		// The status may still be useful when the public key cannot be read.
	}

	return identity;
}

function registrationLabel(identity) {
	switch (identity.registration) {
	case 'disabled': return _('Disabled');
	case 'unconfigured': return _('Setup required');
	case 'idle': return _('Ready to register');
	case 'queued': return _('Queued');
	case 'discovering': return _('Preparing automatic registration');
	case 'pending': return identity.discovery ? _('Awaiting approval in the BPI panel') : _('Awaiting approval');
	case 'registered': return _('Registered');
	case 'error':
		switch (identity.registrationError) {
		case 'controller_unavailable': return _('Controller unavailable');
		case 'controller_rejected': return _('Controller rejected registration');
		default: return _('Registration failed');
		}
	default: return _('Unavailable');
	}
}

return view.extend({
	load: readIdentity,

	render(identity) {
		this.identity = identity;
		this.canWrite = L.hasViewPermission() === true;
		this.feedback = E('p', { 'role': 'status', 'aria-live': 'polite' });
		this.section = E('section', { 'class': 'cbi-section' });
		this.renderIdentity();

		return E('div', {}, [
			E('h2', {}, _('NX-Agent')),
			this.section,
			this.feedback
		]);
	},

	renderIdentity(draft = null) {
		const states = {
			missing: _('No key'),
			ready: _('Key available'),
			invalid: _('Invalid key'),
			unavailable: _('Unavailable')
		};
		const enabled = this.identity.enabled;
		const row = (label, value) => E('div', { 'class': 'tr' }, [
			E('div', { 'class': 'td left' }, label),
			E('div', { 'class': 'td left' }, value)
		]);
		const contents = [
			row(_('Local identity'), states[this.identity.identity])
		];

		if (this.identity.publicKey) {
			const key = E('input', {
				'type': 'text',
				'id': 'nx-agent-public-key',
				'readonly': true,
				'value': this.identity.publicKey,
				'size': 44
			});
			contents.push(row(E('label', { 'for': 'nx-agent-public-key' }, _('Public key')), [
				key, ' ',
				E('button', {
					'type': 'button',
					'class': 'btn',
					'click': () => this.copyKey(key)
				}, _('Copy public key'))
			]));
		} else if (this.identity.identity === 'ready') {
			contents.push(row(_('Public key'), _('Could not read the public key.')));
		}

		const buttons = [
			E('button', {
				'type': 'button',
				'class': 'btn',
				'disabled': this.pending || null,
				'click': () => this.refresh()
			}, _('Refresh'))
		];
		if (!this.identity.discovery && this.canWrite && this.identity.identity === 'missing')
			buttons.push(' ', E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'disabled': this.pending || null,
				'click': () => this.confirmKey()
			}, _('Create local key')));

		const summary = [
			E('div', { 'class': 'table' }, contents),
			E('p', {}, buttons),
			E('h3', {}, _('Controller registration'))
		];
		if (this.identity.discovery) {
			this.enabledInput = null;
			const rows = [
				row(_('Registration mode'), _('Automatic request')),
				row(_('Registration status'), registrationLabel(this.identity))
			];
			if (this.identity.controllerUrl)
				rows.push(row(_('Controller address'), this.identity.controllerUrl));
			if (this.identity.registration === 'registered' && this.identity.address)
				rows.push(row(_('Assigned VPN address'), this.identity.address));
			dom.content(this.section, [...summary, E('div', { 'class': 'table' }, rows)]);
			return;
		}

		const settingsUnavailable = enabled === null || !this.identity.registration ||
			this.identity.registration === 'unavailable';
		const settings = draft || this.identity;
		const disabled = this.pending || !this.canWrite || settingsUnavailable;
		this.enabledInput = E('input', {
			'type': 'checkbox',
			'id': 'nx-agent-registration-enabled',
			'checked': settings.enabled === true || null,
			'disabled': disabled || null,
			'change': () => this.updateSettingsActions()
		});
		this.urlInput = E('input', {
			'type': 'text',
			'id': 'nx-agent-controller-url',
			'value': settings.controllerUrl || '',
			'placeholder': 'https://controller.example:8443',
			'spellcheck': 'false',
			'maxlength': 300,
			'disabled': disabled || null,
			'input': () => this.updateSettingsActions()
		});
		const registrationRows = [
			row(E('label', { 'for': 'nx-agent-registration-enabled' }, _('Enable registration')), this.enabledInput),
			row(E('label', { 'for': 'nx-agent-controller-url' }, _('Controller address')), this.urlInput),
			row(_('Registration token'), settingsUnavailable ? _('Unavailable') :
				this.identity.tokenConfigured ? _('Configured') : _('Setup required')),
			row(_('Registration status'), registrationLabel(this.identity))
		];
		if (this.identity.registration === 'registered' && this.identity.address)
			registrationRows.push(row(_('Assigned VPN address'), this.identity.address));
		this.saveButton = E('button', { 'type': 'submit', 'class': 'btn cbi-button cbi-button-save' }, _('Save settings'));
		this.requestButton = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'click': () => this.confirmRegistration()
		}, _('Request registration'));
		const form = E('form', {
			'submit': event => {
				event.preventDefault();
				this.saveSettings();
			}
		}, [
			E('div', { 'class': 'table' }, registrationRows),
			this.canWrite ? E('p', {}, [this.saveButton, ' ', this.requestButton]) : ''
		]);
		dom.content(this.section, [...summary, form]);
		this.updateSettingsActions();
	},

	settingsDraft() {
		const enabled = this.enabledInput.checked;
		const controllerUrl = this.urlInput.value.trim();
		if (enabled !== this.identity.enabled || controllerUrl !== this.identity.controllerUrl)
			return { enabled, controllerUrl };
		return null;
	},

	canRequestRegistration() {
		return this.enabledInput?.disabled === false && !this.settingsDraft() &&
			this.identity.enabled === true && this.identity.identity === 'ready' &&
			this.identity.tokenConfigured && !!this.identity.controllerUrl &&
			this.identity.registration !== 'queued';
	},

	updateSettingsActions() {
		this.saveButton.disabled = this.enabledInput.disabled || !this.settingsDraft();
		this.requestButton.disabled = !this.canRequestRegistration();
	},

	async saveSettings() {
		const draft = this.settingsDraft();
		if (this.enabledInput.disabled || !draft)
			return;
		if (draft.enabled && !draft.controllerUrl) {
			this.feedback.textContent = _('Enter an HTTPS controller address with an optional port.');
			this.urlInput.focus();
			return;
		}

		this.pending = true;
		this.feedback.textContent = _('Saving registration settings…');
		this.renderIdentity(draft);
		let result;
		try {
			result = await callConfigure(draft.enabled, draft.controllerUrl);
		} catch (error) {
			result = null;
		}
		if (result?.ok === true)
			this.identity = await readIdentity();
		this.pending = false;
		this.renderIdentity(result?.ok === true ? null : draft);
		if (result?.ok === true)
			this.feedback.textContent = _('Registration settings saved.');
		else if (result?.error === 'invalid') {
			this.feedback.textContent = _('Enter an HTTPS controller address with an optional port.');
			this.urlInput.focus();
		} else if (result?.error === 'busy')
			this.feedback.textContent = _('NX-Agent is busy. Try again shortly.');
		else
			this.feedback.textContent = _('Could not save registration settings.');
	},

	confirmRegistration() {
		if (!this.canRequestRegistration())
			return;
		ui.showModal(_('Queue registration?'), [
			E('p', {}, _('NX-Agent will contact the configured controller during its next scheduled run.')),
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
				' ',
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action',
					'click': () => this.requestRegistration()
				}, _('Request registration'))
			])
		]);
	},

	async requestRegistration() {
		if (!this.canRequestRegistration())
			return;
		ui.hideModal();
		this.pending = true;
		this.feedback.textContent = _('Queuing registration…');
		this.renderIdentity();
		let result;
		try {
			result = await callRequestRegistration();
		} catch (error) {
			result = null;
		}
		this.identity = await readIdentity();
		this.pending = false;
		this.renderIdentity();
		if (result?.ok === true)
			this.feedback.textContent = _('Registration queued.');
		else if (result?.error === 'busy')
			this.feedback.textContent = _('NX-Agent is busy. Try again shortly.');
		else
			this.feedback.textContent = _('Could not queue registration.');
	},

	async refresh() {
		if (this.pending)
			return;

		const draft = this.enabledInput?.disabled === false ? this.settingsDraft() : null;
		this.pending = true;
		this.feedback.textContent = _('Reading NX-Agent status…');
		this.renderIdentity(draft);
		this.identity = await readIdentity();
		this.pending = false;
		this.renderIdentity(draft);
		this.feedback.textContent = this.identity.identity === 'unavailable'
			? _('Could not read the NX-Agent status.') : '';
	},

	confirmKey() {
		if (this.pending || !this.canWrite || this.identity.identity !== 'missing')
			return;

		ui.showModal(_('Create local key?'), [
			E('p', {}, _('This creates a WireGuard key on this router. Any existing key is kept.')),
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
				' ',
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action',
					'click': () => this.createKey()
				}, _('Create local key'))
			])
		]);
	},

	async createKey() {
		if (this.pending || !this.canWrite || this.identity.identity !== 'missing')
			return;

		ui.hideModal();
		const draft = this.enabledInput.disabled ? null : this.settingsDraft();
		this.pending = true;
		this.feedback.textContent = _('Creating local key…');
		this.renderIdentity(draft);

		let result;
		try {
			result = await callInitKey();
		} catch (error) {
			result = null;
		}

		this.identity = await readIdentity();
		this.pending = false;
		this.renderIdentity(draft);

		if (result?.ok === true && this.identity.identity === 'ready')
			this.feedback.textContent = _('Local key is available.');
		else if (result?.ok === true)
			this.feedback.textContent = _('The router accepted the request. Refresh to check the local key.');
		else if (result?.error === 'busy')
			this.feedback.textContent = _('Another key creation request is in progress.');
		else
			this.feedback.textContent = _('Could not create the local key.');
	},

	async copyKey(input) {
		try {
			if (navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(input.value);
			} else {
				input.focus();
				input.select();
				if (!document.execCommand('copy'))
					throw new Error('Clipboard unavailable');
			}
			this.feedback.textContent = _('Public key copied.');
		} catch (error) {
			input.focus();
			input.select();
			this.feedback.textContent = _('Copy the selected public key manually.');
		}
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
