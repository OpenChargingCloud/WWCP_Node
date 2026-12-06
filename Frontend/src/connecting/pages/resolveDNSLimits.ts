import type { ResolveDNSLimits } from '../api/webSocketLogins';

/**
 * What the logins of a rights profile may ask for with "ResolveDNS", beside
 * the right to send it (white paper "DNS over OCPP", section 5.2): which
 * names, which record types, and how often - said in a line of the profiles'
 * table, and read from the profile's form.
 *
 * Apart from the page, because a profile saved without them lost them: the
 * form sent what it showed, and the node took the profile as sent.
 */


/** Requests per second where the profile says none, as the node has it. */
export const defaultRequestsPerSecond = 10;

/** The burst where the profile says none, as the node has it. */
export const defaultBurst = 20;


/**
 * The limits in one line: "names *.cpo.example; types A, AAAA; 2.5 a second,
 * 5 at once" - and the defaults said as such.
 */
export function limitsText(limits: ResolveDNSLimits): string {

    const names  = limits.names?.length ? `names ${limits.names.join(', ')}` : 'any name';
    const types  = limits.types?.length ? `types ${limits.types.join(', ')}` : 'any type';
    const rate   = `${limits.requestsPerSecond ?? defaultRequestsPerSecond} a second`;
    const burst  = `${limits.burst ?? defaultBurst} at once`;

    return `${names}; ${types}; ${rate}, ${burst}`;

}


/**
 * The limits as the form says them, or undefined where it says none: the
 * names and types apart by spaces or commas, the rate and the burst as
 * numbers or empty. A number field gives "" for what is no number, and JSON
 * would turn NaN into null anyway - so what is no number is left out: the
 * node's default, as for an empty field.
 */
export function limitsFrom(names: string, types: string, requestsPerSecond: string, burst: string): ResolveDNSLimits | undefined {

    const list    = (text: string) => text.split(/[\s,]+/).filter(entry => entry.length > 0);
    const number  = (text: string) => { const value = Number(text.trim()); return text.trim().length > 0 && Number.isFinite(value) ? value : undefined; };

    const limits: ResolveDNSLimits = {};

    const nameList  = list(names);
    const typeList  = list(types).map(type => type.toUpperCase());
    const rate      = number(requestsPerSecond);
    const atOnce    = number(burst);

    if (nameList.length > 0)  limits.names              = nameList;
    if (typeList.length > 0)  limits.types              = typeList;
    if (rate   !== undefined) limits.requestsPerSecond  = rate;
    if (atOnce !== undefined) limits.burst              = atOnce;

    return Object.keys(limits).length > 0
               ? limits
               : undefined;

}
