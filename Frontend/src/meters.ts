/*
 * A node's meters, as every kind of node's Meters page shows them: what a
 * SunSpec meter said when it was last read, how it stands, and what came of a
 * Modbus request asked of it by hand - with the views of them that a charging
 * station's page and a local controller's draw alike (white paper "Secure
 * Modbus", section 9.7). The page around them is each kind of node's own: a
 * station's names its meters by their EVSEs, a local controller's by their ids.
 */

import { formatTimestamp } from './ui';
import { html, nothing, type TemplateResult } from './view';


/** Where a SunSpec meter is read: a host, Modbus/TLS's port 802 and unit 1 by default. */
export interface MeterEndpoint {
    host:  string;
    port:  number;
    unit:  number;
}

/** Three values of one quantity: one for each phase, and the one for them all. */
export interface PhaseValues {
    all:  number | null;
    L1:   number | null;
    L2:   number | null;
    L3:   number | null;
}

/** What a SunSpec meter said when it was last read. */
export interface MeterReading {
    at:            string;
    manufacturer:  string;
    model:         string;
    version:       string;
    serialNumber:  string;
    /** The SunSpec meter model it was read by: 201 to 204, 211 to 214. */
    sunSpecModel?: number;
    power_W:       PhaseValues;
    current_A:     PhaseValues;
    voltage_V:     PhaseValues;
    frequency_Hz:  number | null;
    imported_Wh:   number | null;
    exported_Wh:   number | null;
}

/** A TLS identity of the store, with the SunSpec role in its certificate, as a meter is shown it. */
export interface MeterIdentity {
    id:        string;
    label:     string;
    role:      string;
    subject:   string;
    notAfter?: string;
    usable?:   boolean;
}

/** A meter's certificate, as somebody checks one. */
export interface MeterCertificate {
    subject:    string;
    issuer:     string;
    notBefore:  string;
    notAfter:   string;
    sha256:     string;
}

/**
 * How a meter that is to be read stands: whether it is, over what, and what
 * it measures - as GET /status/meters and each "meters" event say it, beside
 * what names the meter at each kind of node.
 */
export interface MeterState {
    endpoint:     MeterEndpoint;
    /**
     * "reading", or what is in the way: "connecting", "noIdentity", "untrusted", "refused", "unreachable", "notSunSpec", "failed" - or "notStarted" before the node is.
     * "unreachable" also where its last reading is older than its reading timeout: then that reading no longer counts.
     */
    state:        string;
    since?:       string;
    error?:       string | null;
    connection?:  {
        protocol:     string;
        cipherSuite:  string;
        meter:        MeterCertificate | null;
        identity:     MeterIdentity;
        judged:       string | null;
        /** How the meter describes itself: where its registers begin, the models it has, and the one it is read by. */
        sunSpec?:     { base: number; models: { id: number; address: number; length: number }[]; meter: number };
    } | null;
    reading?:     MeterReading | null;
}

/**
 * What a meter is read for: the grid connection - summed with the other meters
 * said so -, what a plant on the site generates, or anything else.
 */
export type MeterPurpose = 'gridConnection' | 'generation' | 'other';

/** What came of a QueryModbus, with the names OCPP 1.6 gives them. */
export interface ModbusQueryAnswer {
    status:          'Accepted' | 'Rejected';
    /** Where nothing was sent: UnknownEVSE, NoMeter, UnsupportedFunction, InvalidRequest, UnknownIdentity, IdentityDisabled, NoIdentity, NotApplicable, NotConnected, WriteRoleRequired or Busy. */
    reasonCode?:     string;
    evse?:           number;
    unit?:           number;
    function?:       number;
    address?:        number;
    count?:          number;
    /** mbaps, ws, wss or ssh. */
    transport?:      string;
    url?:            string;
    /** Existing or New. */
    connection?:     string;
    /** Answered, Exception, Untrusted, Refused, Unreachable, TimedOut or Failed. */
    outcome?:        string;
    registers?:      number[];
    exceptionCode?:  number;
    exception?:      string;
    requestPDU?:     string;
    responsePDU?:    string;
    signedInAs?:     { credentials: string; method: string; login?: string; identity?: string; role?: string; fingerprint?: string; notAfter?: string };
    meter?:          { accepted: boolean; status: string; certificateFingerprint?: string; rootFingerprint?: string; hostKeyFingerprint?: string; tlsVersion?: string; cipherSuite?: string };
    /** Milliseconds. */
    runtime?:        number;
    error?:          string;
}

/** What came back, down to the bytes. */
export interface ModbusAnswer {
    at:          string;
    endpoint:    MeterEndpoint;
    function:    number;
    name:        string;
    operation:   'read' | 'write';
    address:     number;
    count:       number;
    /** The PDU sent, in hexadecimal. */
    request:     string;
    /** "answered", "exception", or what was in the way: "noIdentity", "untrusted", "refused", "failed". */
    outcome:     string;
    identity?:   MeterIdentity;
    tls?:        { protocol: string; cipherSuite: string; meter: MeterCertificate | null; judged: string | null };
    /** The PDU that came back, in hexadecimal. */
    response?:   string;
    exception?:  { code: number; name: string };
    registers?:  { address: number; value: number }[];
    error?:      string;
    ms?:         number;
}


/**
 * A request asked: what is in its fields is what they say from now on, so
 * that a page that was only asked something does not hold its leaving up.
 */
export function asked(Form: HTMLFormElement): void {

    for (const input of Form.querySelectorAll<HTMLInputElement>('input'))
        input.defaultValue = input.value;

    for (const option of Form.querySelectorAll<HTMLOptionElement>('option'))
        option.defaultSelected = option.selected;

}


/** The longest a reading counts, in seconds - MeterSettings.MaxReadingTimeout. */
export const maxReadingTimeout = 3600;


/**
 * Whether a meter is unreachable only because its last reading no longer
 * counts: then it went so after that reading, not at the "since" of the
 * reading it is in, which was before.
 */
export function staleSince(State: MeterState): boolean {
    return State.state === 'unreachable' && !!State.reading && !!State.since &&
           Date.parse(State.since) <= Date.parse(State.reading.at);
}


/**
 * What a meter read last: when, its power and its energy, imported and
 * exported - as long as that reading counts. One that no longer does says
 * only when it was read.
 */
export function readingRows(State: MeterState): TemplateResult | typeof nothing {

    const reading = State.reading;

    if (!reading)
        return nothing;

    if (State.state !== 'reading')
        return html`<div class="kv"><span class="k">Last read</span><span class="v meter-stale">${formatTimestamp(reading.at)} - no longer counts, so nothing is said of what it measures</span></div>`;

    const power = reading.power_W.all;

    return html`
        <div class="kv"><span class="k">Read at</span><span class="v meter-read-at">${formatTimestamp(reading.at)}</span></div>
        <div class="kv"><span class="k">Power</span><span class="v meter-power">${power === null ? '-' : `${watts(Math.max(power, 0))} imported, ${watts(Math.max(-power, 0))} exported`}</span></div>
        <div class="kv"><span class="k">Energy</span><span class="v meter-energy">${kWh(reading.imported_Wh)} imported, ${kWh(reading.exported_Wh)} exported</span></div>
    `;

}


/** Watts as the page says them: whole, or to a tenth. */
function watts(Value: number): string {
    return `${Number.isInteger(Value) ? Value : Value.toFixed(1)} W`;
}


/** Watt-hours as kilowatt-hours to the watt-hour; "-" where the meter says none. */
function kWh(Wh: number | null): string {
    return Wh === null ? '-' : `${(Wh / 1000).toFixed(3)} kWh`;
}


/** What came back from one request, down to the bytes. */
export function answerView(Answer: ModbusAnswer | ModbusQueryAnswer | string, Identities: MeterIdentity[] = [], Ours = "Station's"): TemplateResult {

    if (typeof Answer === 'string')
        return html`<p class="form-error modbus-error">${Answer}</p>`;

    if ('status' in Answer)
        return queryAnswerView(Answer, Identities, Ours);

    const tone = Answer.outcome === 'answered' ? 'ok' : Answer.outcome === 'exception' ? 'warn' : 'bad';

    return html`
        <div class="modbus-answer">

            <h3>${Answer.name} <span class="chip ${tone}">${outcomeText(Answer)}</span></h3>

            <div class="kv-list">
                ${Answer.identity ? html`<div class="kv"><span class="k">As</span><span class="v">${identityText(Answer.identity)}</span></div>` : nothing}
                ${Answer.tls ? html`<div class="kv"><span class="k">Security</span><span class="v">${Answer.tls.protocol}, <code>${Answer.tls.cipherSuite}</code></span></div>` : nothing}
                <div class="kv"><span class="k">Sent</span><span class="v"><code>${spaced(Answer.request)}</code></span></div>
                ${Answer.response ? html`<div class="kv"><span class="k">Answered</span><span class="v"><code>${spaced(Answer.response)}</code></span></div>` : nothing}
                ${Answer.ms !== undefined ? html`<div class="kv"><span class="k">Took</span><span class="v">${Answer.ms} ms</span></div>` : nothing}
            </div>

            ${Answer.error ? html`<p class="form-error">${Answer.error}</p>` : nothing}

            ${Answer.registers && Answer.registers.length > 0
                  ? html`
                      <div class="table-scroll">
                          <table class="records modbus-registers">
                              <thead><tr><th>Address</th><th>Value</th><th>Hex</th><th>Signed</th><th>Text</th></tr></thead>
                              <tbody>
                                  ${Answer.registers.map(register => html`
                                      <tr>
                                          <td>${register.address}</td>
                                          <td>${register.value}</td>
                                          <td><code>0x${register.value.toString(16).toUpperCase().padStart(4, '0')}</code></td>
                                          <td>${register.value >= 0x8000 ? register.value - 0x10000 : register.value}</td>
                                          <td><code>${textOf(register.value)}</code></td>
                                      </tr>
                                  `)}
                              </tbody>
                          </table>
                      </div>
                    `
                  : nothing}

        </div>
    `;

}


/**
 * Whom the node showed the meter, in words: how it signed in, as which
 * identity of the store by its label where the store still has it, with
 * which role or login.
 */
function signedInText(Client: NonNullable<ModbusQueryAnswer['signedInAs']>, Identities: MeterIdentity[]): string {

    const how      = { Configured: 'As configured', Named: 'As named', Ephemeral: 'Ephemeral', None: 'With nothing' }[Client.credentials] ?? Client.credentials;
    const known    = Client.identity ? Identities.find(identity => identity.id === Client.identity) : undefined;
    const method   = { Certificate: 'a certificate', Password: 'a password', TOTP: 'a one-time password', SSHKey: 'an SSH key', None: '' }[Client.method] ?? Client.method;
    const parts    = [ how ];

    if (known)                 parts.push(known.label);
    else if (Client.identity)  parts.push(Client.identity);
    if (Client.login)          parts.push(`login '${Client.login}'`);
    if (method)                parts.push(method);

    return parts.join(', ') + (Client.role ? ` (${Client.role})` : '');

}


/** The names of the four functions a Modbus client sends. */
const functionNames: Record<number, string> = {
    3:   'Read Holding Registers',
    4:   'Read Input Registers',
    6:   'Write Single Register',
    16:  'Write Multiple Registers'
};


/** What came of a QueryModbus: what the meter said, whom the node showed it and what it made of it - or why nothing was sent. */
export function queryAnswerView(Answer: ModbusQueryAnswer, Identities: MeterIdentity[] = [], Ours = "Station's"): TemplateResult {

    if (Answer.status === 'Rejected')
        return html`
            <div class="modbus-answer">
                <h3>Nothing sent <span class="chip bad">${Answer.reasonCode ?? 'Rejected'}</span></h3>
                ${Answer.error ? html`<p class="form-error">${Answer.error}</p>` : nothing}
            </div>
        `;

    const tone      = Answer.outcome === 'Answered' ? 'ok' : Answer.outcome === 'Exception' ? 'warn' : 'bad';
    const client    = Answer.signedInAs;
    const meter     = Answer.meter;
    const address   = Answer.address ?? 0;

    return html`
        <div class="modbus-answer">

            <h3>${functionNames[Answer.function ?? 0] ?? `Function ${Answer.function}`}
                <span class="chip ${tone}">${Answer.outcome === 'Exception' ? `refused: ${Answer.exception ?? 'exception'} (${Answer.exceptionCode ?? '?'})` : Answer.outcome}</span></h3>

            <div class="kv-list">
                ${client
                      ? html`<div class="kv"><span class="k">Signed in</span><span class="v">${signedInText(client, Identities)}</span></div>
                             ${client.fingerprint ? html`<div class="kv"><span class="k">${Ours} ${client.method === 'SSHKey' ? 'key' : 'certificate'}</span><span class="v"><code>${client.fingerprint}</code></span></div>` : nothing}`
                      : nothing}
                ${meter
                      ? html`<div class="kv"><span class="k">The meter</span><span class="v">${meter.accepted ? meter.status : `${meter.status} - not believed`}</span></div>
                             ${meter.tlsVersion ? html`<div class="kv"><span class="k">Security</span><span class="v">${meter.tlsVersion}, <code>${meter.cipherSuite ?? ''}</code></span></div>` : nothing}
                             ${meter.certificateFingerprint ? html`<div class="kv"><span class="k">Meter's certificate</span><span class="v"><code>${meter.certificateFingerprint}</code></span></div>` : nothing}
                             ${meter.hostKeyFingerprint ? html`<div class="kv"><span class="k">Meter's host key</span><span class="v"><code>${meter.hostKeyFingerprint}</code></span></div>` : nothing}`
                      : nothing}
                ${Answer.url ? html`<div class="kv"><span class="k">Over</span><span class="v"><code>${Answer.url}</code>, ${(Answer.connection ?? '').toLowerCase()} connection</span></div>` : nothing}
                ${Answer.requestPDU ? html`<div class="kv"><span class="k">Sent</span><span class="v"><code>${spaced(Answer.requestPDU)}</code></span></div>` : nothing}
                ${Answer.responsePDU ? html`<div class="kv"><span class="k">Answered</span><span class="v"><code>${spaced(Answer.responsePDU)}</code></span></div>` : nothing}
                ${Answer.runtime !== undefined ? html`<div class="kv"><span class="k">Took</span><span class="v">${Answer.runtime} ms</span></div>` : nothing}
            </div>

            ${Answer.error ? html`<p class="form-error">${Answer.error}</p>` : nothing}

            ${Answer.registers && Answer.registers.length > 0
                  ? html`
                      <div class="table-scroll">
                          <table class="records modbus-registers">
                              <thead><tr><th>Address</th><th>Value</th><th>Hex</th><th>Signed</th><th>Text</th></tr></thead>
                              <tbody>
                                  ${Answer.registers.map((value, index) => html`
                                      <tr>
                                          <td>${address + index}</td>
                                          <td>${value}</td>
                                          <td><code>0x${value.toString(16).toUpperCase().padStart(4, '0')}</code></td>
                                          <td>${value >= 0x8000 ? value - 0x10000 : value}</td>
                                          <td><code>${textOf(value)}</code></td>
                                      </tr>
                                  `)}
                              </tbody>
                          </table>
                      </div>
                    `
                  : nothing}

        </div>
    `;

}


/** What an answer came to, in words. */
function outcomeText(Answer: ModbusAnswer): string {
    switch (Answer.outcome) {
        case 'answered':    return Answer.operation === 'write' ? 'written' : 'answered';
        case 'exception':   return `refused: ${Answer.exception?.name ?? 'exception'} (${Answer.exception?.code ?? '?'})`;
        case 'noIdentity':  return 'nobody to ask as';
        case 'untrusted':   return 'not believed';
        case 'refused':     return 'handshake refused';
        default:            return Answer.outcome;
    }
}


/**
 * The register values typed into a write - separated by commas or blanks,
 * each a decimal number or a hexadecimal one after 0x - or why they are not.
 */
export function registerValues(Text: string): number[] | string {

    const words = Text.split(/[\s,;]+/).filter(word => word.length > 0);

    if (words.length === 0)
        return 'Say what is written: a value, or several separated by commas.';

    const values: number[] = [];

    for (const word of words) {

        const value = /^0x[0-9a-f]+$/i.test(word)
                          ? parseInt(word.slice(2), 16)
                          : /^\d+$/.test(word)
                                ? Number(word)
                                : NaN;

        if (Number.isNaN(value) || value > 0xFFFF)
            return `'${word}' is no register value: a whole number from 0 to 65535, or 0x0000 to 0xFFFF.`;

        values.push(value);

    }

    if (values.length > 123)
        return 'One write carries at most 123 registers.';

    return values;

}


/** An identity as a sentence names it: its label and the role in it. */
export function identityText(Identity: MeterIdentity): string {
    return `${Identity.label} (${Identity.role})`;
}


/** An option for an identity the meter is configured with and the store no longer offers. */
export function missing(Id: string | null, Identities: MeterIdentity[]): TemplateResult | typeof nothing {
    return Id !== null && !Identities.some(identity => identity.id === Id)
               ? html`<option value="${Id}" selected>${Id} - not in the store</option>`
               : nothing;
}


/** The two characters a register holds, where they are printable. */
function textOf(Value: number): string {
    const printable = (code: number) => code >= 0x20 && code < 0x7F ? String.fromCharCode(code) : '.';
    return printable(Value >> 8) + printable(Value & 0xFF);
}


/** Hexadecimal in pairs: "039C400002" as "03 9C 40 00 02". */
function spaced(Hex: string): string {
    return Hex.match(/.{1,2}/g)?.join(' ') ?? Hex;
}


/** A number not typed is none: the node takes its default. */
export function numberOrNull(Value: number): number | null {
    return Number.isNaN(Value) ? null : Value;
}


