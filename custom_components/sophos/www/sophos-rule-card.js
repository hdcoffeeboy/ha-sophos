class SophosRuleCard extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: 'open' });
    this._config = {};
    this._hass = null;
    this._rendered = false;
    this._busy = false;
    this._loading = false;
    this._updatingSwitch = false;
  }

  setConfig(config) {
    if (!config.entity) {
      throw new Error('Please define a rule entity');
    }
    this._config = {
      entity:                  config.entity,
      allow_toggle:            config.allow_toggle !== false,
      allow_member_management: config.allow_member_management !== false,
    };
    this._rendered = false;
  }

  set hass(hass) {
    this._hass = hass;
    if (!this._rendered) {
      this.render();
      this._rendered = true;
    } else {
      this.updateState();
    }
  }

  _getRuleData() {
    const switchEntity = this._hass.states[this._config.entity];
    if (!switchEntity) return null;

    const slug = this._config.entity
      .replace('switch.', '')
      .replace('_enabled', '');

    const memberSensorId = `sensor.${slug}_mac_host_members`;
    const memberSensor = this._hass.states[memberSensorId];

    const ruleName = switchEntity.attributes.friendly_name
      ?.replace(' Enabled', '')
      ?.trim();

    const members = memberSensor?.attributes?.mac_host_members || [];
    const allNetworks = memberSensor?.attributes?.all_source_networks || [];

    return {
      ruleName,
      enabled: switchEntity.state === 'on',
      members,
      allNetworks,
      policyType: switchEntity.attributes.policy_type || '',
      sourceZones: switchEntity.attributes.source_zones || [],
      destZones: switchEntity.attributes.dest_zones || [],
    };
  }

  _getMACHosts() {
    return Object.values(this._hass.states)
      .filter(e => e.entity_id.startsWith('sensor.') &&
                   e.attributes.sophos_name &&
                   e.attributes.type === 'MACAddress')
      .map(e => ({
        sophosName:   e.attributes.sophos_name,
        friendlyName: e.attributes.friendly_name?.replace(' MAC Host', '')?.trim(),
      }))
      .sort((a, b) => a.friendlyName.localeCompare(b.friendlyName));
  }

  async _toggleRule(enabled) {
    if (this._busy) return;
    this._busy = true;
    this._loading = true;
    this.updateState();
    try {
      await this._hass.callService('switch', enabled ? 'turn_on' : 'turn_off', {
        entity_id: this._config.entity,
      });
    } finally {
      this._busy = false;
      this._loading = false;
      this.updateState();
    }
  }

  async _addMember(sophosName) {
    if (!sophosName || this._busy) return;
    this._busy = true;
    this._loading = true;
    this.updateState();
    try {
      const rule = this._getRuleData();
      if (!rule) return;
      await this._hass.callService('sophos', 'add_to_rule', {
        rule_name:    rule.ruleName,
        network_name: sophosName,
      });
    } finally {
      this._busy = false;
      this._loading = false;
      this.updateState();
    }
  }

  async _removeMember(sophosName) {
    if (!sophosName || this._busy) return;
    this._busy = true;
    this._loading = true;
    this.updateState();
    try {
      const rule = this._getRuleData();
      if (!rule) return;
      await this._hass.callService('sophos', 'remove_from_rule', {
        rule_name:    rule.ruleName,
        network_name: sophosName,
      });
    } finally {
      this._busy = false;
      this._loading = false;
      this.updateState();
    }
  }

  render() {
    if (!this._hass || !this._config.entity) return;

    const rule = this._getRuleData();
    if (!rule) {
      this.shadowRoot.innerHTML = `
        <div style="padding:1rem;color:var(--secondary-text-color)">
          Entity not found: ${this._config.entity}
        </div>`;
      return;
    }

    this.shadowRoot.innerHTML = `
      <style>
        :host { display: block; }
        ha-card { position: relative; padding: 1rem 1.25rem; }
        @keyframes spin { to { transform: rotate(360deg); } }
        .overlay { display: none; position: absolute; inset: 0; background: rgba(var(--rgb-card-background-color, 255,255,255), 0.85); border-radius: var(--ha-card-border-radius, 12px); z-index: 10; align-items: center; justify-content: center; }
        .spinner { width: 32px; height: 32px; border: 3px solid var(--divider-color); border-top-color: var(--primary-color); border-radius: 50%; animation: spin 0.8s linear infinite; }
        .header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 1rem; }
        .rule-name { font-size: 16px; font-weight: 500; color: var(--primary-text-color); display: flex; align-items: center; gap: 8px; }
        .rule-meta { font-size: 12px; color: var(--secondary-text-color); margin-top: 2px; }
        .status-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
        .toggle-wrap { display: flex; align-items: center; }
        .section-label { font-size: 11px; font-weight: 500; color: var(--secondary-text-color); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 8px; margin-top: 1rem; }
        .member-row { display: flex; align-items: center; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid var(--divider-color); }
        .member-row:last-child { border-bottom: none; }
        .member-name { font-size: 14px; color: var(--primary-text-color); }
        .member-meta { font-size: 12px; color: var(--secondary-text-color); }
        .remove-btn { background: none; border: 1px solid var(--divider-color); border-radius: 6px; padding: 4px 10px; cursor: pointer; color: var(--error-color, #c00); font-size: 12px; }
        .remove-btn:hover { background: var(--error-color, #c00); color: white; }
        .add-section { display: flex; gap: 8px; margin-top: 1rem; }
        .add-select { flex: 1; font-size: 14px; padding: 6px 8px; border: 1px solid var(--divider-color); border-radius: 6px; background: var(--card-background-color); color: var(--primary-text-color); }
        .add-btn { background: none; border: 1px solid var(--divider-color); border-radius: 6px; padding: 6px 12px; cursor: pointer; color: var(--primary-text-color); font-size: 14px; white-space: nowrap; }
        .add-btn:hover { background: var(--secondary-background-color); }
        .empty { font-size: 13px; color: var(--secondary-text-color); padding: 8px 0; font-style: italic; }
      </style>

      <ha-card>
        <div class="overlay" id="loadingOverlay">
          <div class="spinner"></div>
        </div>

        <div class="header">
          <div>
            <div class="rule-name">
              <span class="status-dot" id="statusDot"></span>
              <span id="ruleName">${rule.ruleName}</span>
            </div>
            <div class="rule-meta" id="ruleMeta"></div>
          </div>
          ${this._config.allow_toggle ? `
            <div class="toggle-wrap">
              <ha-switch id="ruleSwitch"></ha-switch>
            </div>
          ` : ''}
        </div>

        <div class="section-label" id="membersLabel">Members</div>
        <div id="membersList"></div>

        ${this._config.allow_member_management ? `
          <div class="add-section">
            <select class="add-select" id="addSelect">
              <option value="">Add a device...</option>
            </select>
            <button class="add-btn" id="addBtn">Add</button>
          </div>
        ` : ''}
      </ha-card>
    `;

    if (this._config.allow_toggle) {
      this.shadowRoot.getElementById('ruleSwitch')
        ?.addEventListener('change', e => {
          if (!this._updatingSwitch) this._toggleRule(e.target.checked);
        });
    }

    if (this._config.allow_member_management) {
      this.shadowRoot.getElementById('addBtn')
        ?.addEventListener('click', () => {
          const sel = this.shadowRoot.getElementById('addSelect');
          if (sel?.value) {
            const val = sel.value;
            sel.value = '';
            this._addMember(val);
          }
        });
    }

    this.updateState();
  }

  updateState() {
    if (!this._hass || !this._config.entity) return;

    const rule = this._getRuleData();
    if (!rule) return;

    const overlay = this.shadowRoot.getElementById('loadingOverlay');
    if (overlay) overlay.style.display = this._loading ? 'flex' : 'none';

    const macHosts = this._getMACHosts();
    const availableHosts = macHosts.filter(h => !rule.members.includes(h.sophosName));
    const zones = rule.sourceZones.length && rule.destZones.length
      ? `${rule.sourceZones.join(', ')} → ${rule.destZones.join(', ')}`
      : rule.policyType;

    const dot = this.shadowRoot.getElementById('statusDot');
    if (dot) dot.style.background = rule.enabled
      ? 'var(--success-color, #1D9E75)'
      : 'var(--disabled-color, #888)';

    const meta = this.shadowRoot.getElementById('ruleMeta');
    if (meta) meta.textContent = zones;

    const sw = this.shadowRoot.getElementById('ruleSwitch');
    if (sw && sw.checked !== rule.enabled) {
      this._updatingSwitch = true;
      sw.checked = rule.enabled;
      this._updatingSwitch = false;
    }

    const label = this.shadowRoot.getElementById('membersLabel');
    if (label) label.textContent = `Members (${rule.members.length})`;

    const list = this.shadowRoot.getElementById('membersList');
    if (list) {
      if (rule.members.length === 0) {
        list.innerHTML = '<div class="empty">No members</div>';
      } else {
        list.innerHTML = rule.members.map(m => {
          const host = macHosts.find(h => h.sophosName === m);
          const friendlyName = host ? host.friendlyName : m;
          return `
            <div class="member-row">
              <div>
                <div class="member-name">${friendlyName}</div>
                <div class="member-meta">${m}</div>
              </div>
              ${this._config.allow_member_management
                ? `<button class="remove-btn" data-sophos="${m}">Remove</button>`
                : ''}
            </div>`;
        }).join('');

        if (this._config.allow_member_management) {
          list.querySelectorAll('.remove-btn').forEach(btn => {
            btn.addEventListener('click', () => {
              if (!this._busy) this._removeMember(btn.dataset.sophos);
            });
          });
        }
      }
    }

    const sel = this.shadowRoot.getElementById('addSelect');
    if (sel) {
      const current = sel.value;
      sel.innerHTML = '<option value="">Add a device...</option>' +
        availableHosts.map(h =>
          `<option value="${h.sophosName}">${h.friendlyName}</option>`
        ).join('');
      sel.value = current;
    }
  }

  getCardSize() { return 4; }

  static getStubConfig() {
    return { entity: '', allow_toggle: true, allow_member_management: true };
  }
}

customElements.define('sophos-rule-card', SophosRuleCard);

window.customCards = window.customCards || [];
window.customCards.push({
  type: 'sophos-rule-card',
  name: 'Sophos Rule Card',
  description: 'Manage a Sophos firewall rule and its members',
});