import type { LocalTime, LogLevel } from './api/client';

export function errorMessage(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
}

/**
 * Anything on a page that can be typed into or pressed.
 *
 * Kept as one type because the only thing wanted of them here is that they can
 * all be switched off and on again.
 */
type Control = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement | HTMLButtonElement;

/** What a page says while it is telling the node. */
export const beingSaved = 'Saving ...';

/**
 * Hold a part of a page still while the node is being told, and say so.
 *
 * Measured on the vehicle's web interface, over a link that took two seconds
 * to answer: somebody pressed Save and carried on working, as anybody does when
 * nothing has happened yet. The answer arrived, the page redrew itself from
 * it, and what had been typed in the meantime was simply gone - and the page
 * said "Saved, and in effect.". Holding it still makes that impossible rather
 * than unlikely: what cannot be typed in those two seconds cannot be thrown
 * away by the answer.
 *
 * Controls that were already switched off stay off afterwards: a role that may
 * look but not change must not be handed a live form by a save that failed.
 *
 * Read every field BEFORE calling this, never inside Doing. The form is
 * switched off before Doing runs, and FormData leaves a disabled control out
 * of the form entirely - so field() in there returns the empty string and
 * isChecked() false, which a page reads as "do not change it". Measured on the
 * charging station's V2G page: it answered 200, said "Saved.", redrew itself
 * with the old values and left the file untouched. Nothing about that looks
 * like a bug from the outside.
 */
export async function whileSaving<T>(Page:    HTMLElement,
                                     Saying:  HTMLElement | null,
                                     Doing:   () => Promise<T>): Promise<T> {

    const controls      = [...Page.querySelectorAll<Control>('input, select, textarea, button')];
    const alreadyOff    = new Set(controls.filter(control => control.disabled));

    // A browser takes the focus away from a control as it is switched off,
    // and Chrome gives it to nothing when the control is switched on again:
    // the field somebody was typing into, kept with its text by a page drawn
    // by view.ts, had lost its focus all the same once the DNS switch had
    // saved (found by the gateway, in Chrome).
    const focused       = Page.ownerDocument?.activeElement ?? null;
    const hadFocus      = controls.find(control => control === focused) ?? null;

    for (const control of controls)
        control.disabled = true;

    if (Saying !== null)
        Saying.textContent = beingSaved;

    try
    {
        return await Doing();
    }
    finally
    {
        for (const control of controls)
            if (!alreadyOff.has(control))
                control.disabled = false;

        // Back to the control that had it - unless somebody has put it
        // somewhere else meanwhile.
        const now = Page.ownerDocument?.activeElement ?? null;

        if (hadFocus !== null && hadFocus.isConnected && (now === null || now === Page.ownerDocument?.body))
            hadFocus.focus();

        // Whatever happened, it is no longer happening. What it turned into -
        // "Saved", or a sentence about why not - is the page's to say.
        if (Saying !== null)
            Saying.textContent = '';
    }

}

/**
 * Only a path of this node may be where somebody is sent after signing in.
 *
 * Asked the way a browser will read it: the path is resolved against an
 * origin of its own, and whatever arrives at any other is refused. The rule
 * was that it starts with "/" and not with "//", and a browser reads
 * "/\evil.example" and "/<tab>/evil.example" as "//evil.example" - a
 * backslash is a slash to it, and a tab or a line break is dropped before
 * anything is read. The router's pushState would have refused another
 * origin; this does not leave that to it.
 */
export function safeNext(value: string | null): string | null {

    if (value === null || !value.startsWith('/'))
        return null;

    const here = 'http://this.node.invalid';

    try {
        return new URL(value, here).origin === here ? value : null;
    }
    catch {
        return null;
    }

}

/** Read a form field as a trimmed string. */
export function field(form: HTMLFormElement, name: string, trim = true): string {
    const value = String(new FormData(form).get(name) ?? '');
    return trim ? value.trim() : value;
}

/** Whether one box of a form is ticked. */
export function isChecked(form: HTMLFormElement, name: string): boolean {
    return new FormData(form).get(name) !== null;
}

/**
 * Read a form field as a number; NaN when it is empty or not one.
 *
 * Empty is asked first, because Number('') is 0: on the energy meter, a field
 * somebody emptied went to the meter as 0 - no retries, no CNAME followed, a
 * timeout the meter refused the whole save over - where it said nothing. NaN
 * goes as null, which the node takes for not given.
 */
export function numberField(form: HTMLFormElement, name: string): number {
    return numberFrom(field(form, name));
}

/**
 * Read what was typed as a number, as numberField reads a form's field: NaN
 * when it is empty or not one. For an input outside a form - a port in a row
 * of the name servers, which Number(input.value) made 0 once emptied, where the
 * node takes no port for the port of the transport.
 */
export function numberFrom(Text: string): number {
    const text = Text.trim();
    return text === '' ? NaN : Number(text);
}


/**
 * Put text on the clipboard, and say what happened in words a person can act
 * on.
 *
 * The clipboard is only there on a secure origin, and a node reached at a LAN
 * address over plain HTTP is not one. Saying so beats a button that silently
 * does nothing - which is why this returns a message rather than a boolean.
 */
export async function copyText(Text: string, Fallback?: HTMLInputElement | HTMLTextAreaElement): Promise<string> {

    try {
        await navigator.clipboard.writeText(Text);
        return 'Copied.';
    }
    catch {

        Fallback?.select();

        return Fallback
                   ? 'Selected - copy it with Ctrl+C.'
                   : 'This browser will not let the page copy; select the text and copy it.';

    }

}


// Times

/** The node's local time, or null for the browser's own. */
let localTime: LocalTime | null = null;

/**
 * Show every time from now on in the given local time - the node's, which
 * "me" says - or, given nothing, in the browser's own: a node with no local
 * time set says none.
 */
export function setLocalTime(Value: LocalTime | null | undefined): void {

    localTime = Value !== null && Value !== undefined &&
                (Value.timeZone !== undefined || Value.offset !== undefined || Value.nextOffset !== undefined)
                    ? { ...Value }
                    : null;

    formats.clear();

}

/**
 * The time zone a moment is shown in, as Intl takes it: the node's time zone,
 * the offset set by hand for that moment, or undefined for the browser's own.
 */
export function timeZoneAt(At: Date, Local: LocalTime | null = localTime): string | undefined {

    if (Local === null)
        return undefined;

    if (Local.timeZone !== undefined)
        return Local.timeZone;

    if (Local.nextOffset     !== undefined &&
        Local.nextTransition !== undefined &&
        At.getTime() >= Date.parse(Local.nextTransition))
        return Local.nextOffset;

    return Local.offset;

}

/**
 * The formatters, made once for each time zone.
 *
 * toLocaleTimeString builds one of these on every call, and the log page calls
 * it once per line: 234 ms of a 597 ms redraw at 1959 entries went on the
 * clock alone, against 63 ms with the formatter kept. It reads the browser's
 * locale when the page loads, which is the one moment it can change. A format
 * keeps the time zone it was made in, so there is one for each zone a moment
 * is shown in: the node's, or before and after a transition set by hand.
 */
const formats = new Map<string, Intl.DateTimeFormat>();

const timeOfDayOptions: Intl.DateTimeFormatOptions = {
    hour:                    '2-digit',
    minute:                  '2-digit',
    second:                  '2-digit',
    fractionalSecondDigits:  3,
    hour12:                  false
};

const wholeMomentOptions: Intl.DateTimeFormatOptions = { dateStyle: 'medium', timeStyle: 'medium' };

/**
 * A format with the given options in the time zone the given moment is shown
 * in - made once for each, and the browser's own zone where the node named one
 * the browser does not know.
 *
 * @param Name     what the options are known by, for the format to be kept under.
 */
export function dateFormat(Name: string, Options: Intl.DateTimeFormatOptions, At: Date): Intl.DateTimeFormat {

    const zone  = timeZoneAt(At);
    const key   = `${Name}|${zone ?? ''}`;

    let format  = formats.get(key);

    if (format === undefined)
    {

        try
        {
            format = new Intl.DateTimeFormat([], zone === undefined ? Options : { ...Options, timeZone: zone });
        }
        catch
        {
            format = new Intl.DateTimeFormat([], Options);
        }

        formats.set(key, format);

    }

    return format;

}

/** The time of day with milliseconds - the column in front of every log line. */
export function formatTime(iso: string): string {

    const date = new Date(iso);

    if (Number.isNaN(date.getTime()))
        return iso;

    return dateFormat('timeOfDay', timeOfDayOptions, date).format(date);

}

/**
 * A moment as an input of type datetime-local shows it, to the minute: in the
 * local time the node shows, or the browser's own.
 */
export function inputValueOf(iso: string | undefined): string {

    if (iso === undefined)
        return '';

    const at = new Date(iso);

    if (Number.isNaN(at.getTime()))
        return '';

    const wall = wallClockOf(at, timeZoneAt(at));

    return `${wall.year}-${two(wall.month)}-${two(wall.day)}T${two(wall.hour)}:${two(wall.minute)}`;

}

/**
 * The moment an input of type datetime-local means, in the local time the node
 * shows - or the browser's own - or null where it means none.
 */
export function momentOfInput(Text: string): Date | null {

    const parts = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(Text.trim());

    if (parts === null)
        return null;

    const [year, month, day, hour, minute, second] = parts.slice(1).map(part => Number(part ?? 0)) as [number, number, number, number, number, number];

    // As if it were UTC, and then by the offset at that moment - twice, for a
    // moment close to a transition.
    const asUTC  = Date.UTC(year, month - 1, day, hour, minute, second);
    let   at     = asUTC;

    for (let round = 0; round < 2; round++)
    {
        const wall = wallClockOf(new Date(at), timeZoneAt(new Date(at)));
        at = asUTC - (Date.UTC(wall.year, wall.month - 1, wall.day, wall.hour, wall.minute, wall.second) - Math.floor(at / 1000) * 1000);
    }

    const moment = new Date(at);

    return Number.isNaN(moment.getTime()) ? null : moment;

}

/** The date and the time of day of a moment on the clocks of a time zone, or the browser's. */
function wallClockOf(At: Date, Zone: string | undefined): { year: number; month: number; day: number; hour: number; minute: number; second: number } {

    if (Zone !== undefined)
    {
        try
        {

            const parts = new Intl.DateTimeFormat('en-US', {
                              timeZone: Zone, hourCycle: 'h23',
                              year: 'numeric', month: '2-digit', day: '2-digit',
                              hour: '2-digit', minute: '2-digit', second: '2-digit'
                          }).formatToParts(At);

            const of = (type: Intl.DateTimeFormatPartTypes) => Number(parts.find(part => part.type === type)?.value ?? 0);

            return { year: of('year'), month: of('month'), day: of('day'), hour: of('hour'), minute: of('minute'), second: of('second') };

        }
        catch
        {
            // A zone the browser does not know: its own, as everywhere else.
        }
    }

    return { year: At.getFullYear(), month: At.getMonth() + 1, day: At.getDate(), hour: At.getHours(), minute: At.getMinutes(), second: At.getSeconds() };

}

function two(Value: number): string {
    return String(Value).padStart(2, '0');
}

/**
 * What a format's locale writes between the seconds and their fraction - "."
 * in English, "," in German - as the time of day in front of every log line
 * writes it. Asked once for each format: the log page asks for a moment once
 * for each line.
 */
const fractionSeparators = new WeakMap<Intl.DateTimeFormat, string>();

function fractionSeparatorOf(Moment: Intl.DateTimeFormat): string {

    let separator = fractionSeparators.get(Moment);

    if (separator === undefined)
    {

        const parts  = new Intl.DateTimeFormat(Moment.resolvedOptions().locale, { second: '2-digit', fractionalSecondDigits: 3 }).
                           formatToParts(0);
        const at     = parts.findIndex(part => part.type === 'fractionalSecond');

        separator    = at > 0 && parts[at - 1]!.type === 'literal' ? parts[at - 1]!.value : '.';

        fractionSeparators.set(Moment, separator);

    }

    return separator;

}

/**
 * The whole moment, for the title of a log line and for the details - its
 * milliseconds after the seconds, where the locale writes the seconds: added
 * to the end, they came after the "PM" of a twelve-hour clock, "3:52:17
 * PM.123". A date style and fractional seconds cannot be asked of one format.
 * And set off from them as the locale sets them off, as the time of day in
 * front of the same line does: "16:47:22,700" beside "16:47:22.700" was one
 * moment written two ways (found by the meter).
 */
export function formatTimestamp(iso:      string,
                                Moment?:  Intl.DateTimeFormat): string {

    const date = new Date(iso);

    if (Number.isNaN(date.getTime()))
        return iso;

    Moment ??= dateFormat('wholeMoment', wholeMomentOptions, date);

    const milliseconds = fractionSeparatorOf(Moment) + String(date.getMilliseconds()).padStart(3, '0');

    return Moment.formatToParts(date).
                  map(part => part.type === 'second' ? part.value + milliseconds : part.value).
                  join('');

}

/** How long ago, in the words somebody would use. */
export function formatSince(iso: string): string {

    const then = new Date(iso).getTime();

    if (Number.isNaN(then))
        return iso;

    const seconds = Math.max(0, Math.round((Date.now() - then) / 1000));

    if (seconds <   60)  return `${seconds}s ago`;
    if (seconds < 3600)  return `${Math.round(seconds /    60)}m ago`;
    if (seconds < 86400) return `${Math.round(seconds /  3600)}h ago`;

    return `${Math.round(seconds / 86400)}d ago`;

}


// Numbers

/**
 * A measurement, with the digits it is worth and nothing where there is no
 * value. An empty cell reads as a page that failed to render.
 */
export function formatNumber(value: number | null | undefined, digits = 2): string {

    if (value === null || value === undefined || Number.isNaN(value))
        return '-';

    return value.toLocaleString([], {
               minimumFractionDigits: digits,
               maximumFractionDigits: digits
           });

}


// Values of the configuration page

/**
 * One value of the configuration, as a line of text. Everything the node
 * sends is rendered, whether this page knew about it or not - so a new field
 * on the server shows up here without a change.
 */
export function formatValue(value: unknown): string {

    if (value === null || value === undefined)
        return '-';

    if (typeof value === 'boolean')
        return value ? 'yes' : 'no';

    if (Array.isArray(value))
        return value.length === 0 ? '-' : value.map(formatValue).join(', ');

    if (typeof value === 'object')
        return JSON.stringify(value);

    // A field the node left empty is a field with nothing in it, and an empty
    // cell reads as a page that failed to render.
    const text = String(value);

    if (text.trim().length === 0)
        return '-';

    // The node writes its times in ISO 8601, which is the right thing to send
    // and the wrong thing to read.
    if (isTimestamp(text))
        return formatTimestamp(text);

    return text;

}

/** Whether a string is an ISO 8601 moment, as the node writes them. */
function isTimestamp(text: string): boolean {
    return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(text) &&
           !Number.isNaN(new Date(text).getTime());
}

/**
 * The words that are not words: an acronym the node sends in lower case
 * belongs on the page in the case people write it in. Every kind of node's
 * list, in one: no word of it is spelt two ways.
 */
const acronyms = new Map<string, string>([
    ['id',    'ID'],
    ['ids',   'IDs'],
    ['url',   'URL'],
    ['uri',   'URI'],
    ['http',  'HTTP'],
    ['https', 'HTTPS'],
    ['api',   'API'],
    ['os',    'OS'],
    ['nts',   'NTS'],
    ['ntp',   'NTP'],
    ['dns',   'DNS'],
    ['tls',   'TLS'],
    ['udp',   'UDP'],
    ['edns',  'EDNS'],
    ['ttl',   'TTL'],
    ['aead',  'AEAD'],
    ['ke',    'KE'],
    ['aeadalgorithms', 'AEAD algorithms'],
    ['mac',   'MAC'],
    ['ms',    'ms'],
    ['kw',    'kW'],
    ['kwh',   'kWh'],
    ['ocpp',  'OCPP'],
    ['csms',  'CSMS'],
    ['evse',  'EVSE'],
    ['evses', 'EVSEs'],
    ['v2g',   'V2G'],
    ['mo',    'MO'],
    ['sdp',   'SDP'],
    ['slac',  'SLAC'],
    ['secc',  'SECC'],
    ['evcc',  'EVCC'],
    ['vin',   'VIN'],
    ['soc',   'SoC'],
    ['soh',   'SoH'],
    ['t1s',   'T1S'],
    ['ocpi',  'OCPI'],
    ['cpo',   'CPO'],
    ['emsp',  'EMSP'],
    ['cdr',   'CDR'],
    ['cdrs',  'CDRs'],
    ['uid',   'UID']
]);

/** "frontendFiles" reads better as "Frontend files". */
export function humanizeKey(key: string): string {

    // An acronym before a word is a word of its own: "EVSEIds" is "EVSE Ids", read "EVSE IDs".
    const words = key.replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2').
                      replace(/([a-z0-9])([A-Z])/g, '$1 $2').
                      replace(/_/g, ' ').
                      split(' ').
                      filter(word => word.length > 0).
                      reduce(capitalsInside, []);

    return words.map((word, index) => {

               const acronym = acronyms.get(word.toLowerCase());

               if (acronym !== undefined)
                   return acronym;

               // A C after the words it belongs to is a unit: the charging
               // station's warningC and temperatureC are degrees Celsius, and
               // read "Warning c" and "Temperature c".
               if (word === 'C' && index > 0)
                   return '°C';

               // Only the first word is capitalised: "Server name", not
               // "Server Name" - this is a label, not a headline.
               return index === 0
                          ? word.charAt(0).toUpperCase() + word.slice(1)
                          : word.toLowerCase();

           }).join(' ');

}

/**
 * SoC and SoH whole again: they have a capital inside, where a key is cut
 * into words. OCPP 2.1 writes targetSoC and soH, which read "Target so c" and
 * "So h" - and with a C read as a unit, "Target so °C".
 */
function capitalsInside(words: string[], word: string): string[] {

    const last = words.length > 0 ? words[words.length - 1] : undefined;

    if (last !== undefined && /^so$/i.test(last) && /^[CH]$/.test(word))
        words[words.length - 1] = last + word;
    else
        words.push(word);

    return words;

}


// Log levels

/** Whether a level is at least as loud as another. */
export function isAtLeast(level: LogLevel, minimum: LogLevel): boolean {

    const order: LogLevel[] = ['debug', 'info', 'notice', 'warning', 'error', 'critical'];

    return order.indexOf(level) >= order.indexOf(minimum);

}
