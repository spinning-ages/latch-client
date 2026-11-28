'use strict';
const net = require('net');
const { domainToASCII } = require('url');
const TYPES = ['domain','domain_suffix','domain_keyword','ip_cidr','process_name','process_path','port','network','private'];
function validateRouting(input) {
  const final = input.final || 'proxy';
  if (!['proxy','direct','block'].includes(final)) throw new Error('Choose a default routing action.');
  if (!Array.isArray(input.rules || []) || (input.rules || []).length > 200) throw new Error('Use at most 200 routing rules.');
  const rules = (input.rules || []).map((rule, index) => {
    const fail = text => { throw new Error(`Rule ${index + 1}: ${text}`); };
    if (!rule || !TYPES.includes(rule.type)) fail('unknown match type.');
    if (!['proxy','direct','block'].includes(rule.action)) fail('choose an action.');
    if (rule.enabled !== undefined && typeof rule.enabled !== 'boolean') fail('invalid enabled state.');
    if (!['any','tcp','udp'].includes(rule.network || 'any')) fail('choose TCP, UDP or Any.');
    if (rule.type === 'network' && rule.network && rule.network !== 'any') fail('use Any transport when matching TCP / UDP directly.');
    let values = String(rule.value || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
    if (rule.type === 'private') values = [];
    else if (!values.length || values.length > 100) fail('enter between 1 and 100 values.');
    values = values.map(value => {
      if (value.length > 512 || /[\x00-\x1f]/.test(value)) fail('invalid value.');
      if (['domain','domain_suffix'].includes(rule.type)) {
        value = domainToASCII(value.replace(/^\*\.|^\./, '')).toLowerCase();
        if (!value || value.length > 253 || !value.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) fail('enter a domain without a URL or path.');
      }
      if (rule.type === 'ip_cidr') {
        const [host,prefix,extra] = value.split('/'), version = net.isIP(host);
        if (!version || extra !== undefined || (prefix !== undefined && (!/^\d+$/.test(prefix) || Number(prefix) > (version === 4 ? 32 : 128)))) fail('enter a valid IPv4/IPv6 address or network.');
      }
      if (rule.type === 'port') {
        if (!/^\d+(?:[-:]\d+)?$/.test(value)) fail('use a port or range such as 8000-9000.');
        const [first,last = first] = value.split(/[-:]/).map(Number);
        if (first < 1 || last > 65535 || first > last) fail('ports must be between 1 and 65535.');
        value = first === last ? String(first) : first + ':' + last;
      }
      if (rule.type === 'network' && !['tcp','udp'].includes(value)) fail('use tcp or udp.');
      if (rule.type === 'process_name' && /[\\/]/.test(value)) fail('use an executable name, or select Process path.');
      if (rule.type === 'process_path' && !/^(?:[a-z]:\\|\\\\)/i.test(value)) fail('use an absolute Windows path.');
      return value;
    });
    return { type: rule.type, value: [...new Set(values)].join('\n'), action: rule.action, network: rule.network || 'any', enabled: rule.enabled !== false };
  });
  return { final, rules };
}
function compileRouting(input) {
  const settings = validateRouting(input), rules = [];
  for (const rule of settings.rules.filter(r => r.enabled)) {
    const values = rule.value.split('\n');
    const match = {};
    if (rule.type === 'private' || rule.type === 'ip_cidr') rules.push({action:'resolve'});
    if (rule.type === 'private') match.ip_is_private = true;
    else if (rule.type === 'port') {
      const ports = values.filter(v => !v.includes(':')).map(Number), ranges = values.filter(v => v.includes(':'));
      if (ports.length) match.port = ports;
      if (ranges.length) match.port_range = ranges;
    } else match[rule.type] = values;
    if (rule.network !== 'any') match.network = [rule.network];
    rules.push({...match,...(rule.action === 'block' ? {action:'reject'} : {action:'route',outbound:rule.action})});
  }
  if (settings.final === 'block') rules.push({action:'reject'});
  return {rules,final:settings.final === 'block' ? 'direct' : settings.final};
}
module.exports = {validateRouting,compileRouting};
