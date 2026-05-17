class SophosRuleCard extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: 'open' });
    this._config = {};
    this._hass = null;
  }

  setConfig(config) {
    if (!config.entity) {
      throw new Error('Please define a rule entity');
    }
    this._config = {
      entity:               config.entity,
      allow_toggle:         config.allow_toggle !== false,
      allow_member_management: config.allow_member_management !== false,
    };
    this.render();
  }

  set hass(hass) {
    this._hass = hass;
    this.render();
  }

  _getRuleData() {
    const switchEntity = this._hass.states[this._config.entity];
    if (!switchEntity) return null;

    const slug = this._config.entity
      .replace('switch.', '')
      .replace('_enabled', '');

    const memberSensorId = `sensor.sophos_rule_mac_members_${slug}`;
    const memberSensor = this._hass.states[memberSensorId];

    console.log('Sophos card - slug:', slug);
    console.log('Sophos card - memberSensorId:', memberSensorId);
    console.log('Sophos card - memberSensor found:', !!memberSensor);
    console.log('Sophos card - members:', memberSensor?.attributes?.mac_host_members);
 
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
        sophosName: e.attributes.sophos_name,
        friendlyName: e.attributes.friendly_name?.replace(' MAC Host', '')?.trim(),
      }))
      .sort((a, b) => a.friendlyName.localeCompare(b.friendlyName));
  }

  async _toggleRule(enabled) {
    const sw = this.shadowRoot.getElementById('ruleSwitch');
    if (sw) sw.disabled = true;
    await this._hass.callService('switch', enabled ? 'turn_on' : 'turn_off', {
        entity_id: this._config.entity,
    });
    if (sw) sw.disabled = false;
  }
     
  async _addMember(sophosName) {
    const rule = this._getRuleData();
    if (!rule) return;
    await this._hass.callService('sophos', 'add_to_rule', {
      rule_name:    rule.ruleName,
      network_name: sophosName,
    });
  }

  async _removeMember(sophosName) {
    const rule = this._getRuleData();
    if (!rule) return;
    await this._hass.callService('sophos', 'remove_from_rule', {
      rule_name:    rule.ruleName,
      network_name: sophosName,
    });
  }

  render() {
    if (!this._hass || !this._config.entity) return;

    const rule = this._getRuleData();
    if (!rule) {
      this.shadowRoot.innerHTML = `<div style="padding:1rem;color:var(--secondary-text-color)">Entity not found: ${this._config.entity}</div>`;
      return;
    }

    const macHosts = this._getMACHosts();
    const availableHosts = macHosts.filter(h => !rule.members.includes(h.sophosName));
    const zones = rule.sourceZones.length && rule.destZones.length
      ? `${rule.sourceZones.join(', ')} → ${rule.destZones.join(', ')}`
      : rule.policyType;

    this.shadowRoot.innerHTML = `
      <style>
        :host { display: block; }
        ha-card { padding: 1rem 1.25rem; }
        .header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 1rem; }
        .rule-name { font-size: 16px; font-weight: 500; color: var(--primary-text-color); display: flex; align-items: center; gap: 8px; }
        .rule-meta { font-size: 12px; color: var(--secondary-text-color); margin-top: 2px; }
        .status-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; background: ${rule.enabled ? 'var(--success-color, #1D9E75)' : 'var(--disabled-color, #888)'}; }
        .toggle-wrap { display: flex; align-items: center; }
        ha-switch { --mdc-theme-secondary: var(--success-color, #1D9E75); }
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
        <div class="header">
          <div>
            <div class="rule-name">
              <span class="status-dot"></span>
              ${rule.ruleName}
            </div>
            <div class="rule-meta">${zones}</div>
          </div>
          ${this._config.allow_toggle ? `
            <div class="toggle-wrap">
              <ha-switch id="ruleSwitch" ${rule.enabled ? 'checked' : ''}></ha-switch>
            </div>
          ` : ''}
        </div>

        <div class="section-label">Members (${rule.members.length})</div>
        <div id="membersList">
          ${rule.members.length === 0
            ? '<div class="empty">No members</div>'
            : rule.members.map(m => {
                const host = macHosts.find(h => h.sophosName === m);
                const friendlyName = host ? host.friendlyName : m;
                return `
                  <div class="member-row">
                    <div>
                      <div class="member-name">${friendlyName}</div>
                      <div class="member-meta">${m}</div>
                    </div>
                    ${this._config.allow_member_management ? `
                      <button class="remove-btn" data-sophos="${m}">Remove</button>
                    ` : ''}
                  </div>
                `;
              }).join('')
          }
        </div>

        ${this._config.allow_member_management ? `
          <div class="add-section">
            <select class="add-select" id="addSelect">
              <option value="">Add a device...</option>
              ${availableHosts.map(h =>
                `<option value="${h.sophosName}">${h.friendlyName}</option>`
              ).join('')}
            </select>
            <button class="add-btn" id="addBtn">Add</button>
          </div>
        ` : ''}
      </ha-card>
    `;

    if (this._config.allow_toggle) {
      this.shadowRoot.getElementById('ruleSwitch')
        ?.addEventListener('change', e => this._toggleRule(e.target.checked));
    }

    if (this._config.allow_member_management) {
    this.shadowRoot.querySelectorAll('.remove-btn').forEach(btn => {
        btn.addEventListener('click', () => this._removeMember(btn.dataset.sophos));
    });
    this.shadowRoot.getElementById('addBtn')
        ?.addEventListener('click', () => {
        const sel = this.shadowRoot.getElementById('addSelect');
        if (sel?.value) this._addMember(sel.value);
        });
    this.shadowRoot.getElementById('addSelect')
        ?.addEventListener('mousedown', e => e.stopPropagation());
    }
  }

  getCardSize() { return 4; }

  static getConfigElement() {
    return document.createElement('sophos-rule-card-editor');
  }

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