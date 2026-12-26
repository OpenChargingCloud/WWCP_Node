import type { Certificate, CertificateStore, JudgementOutcome, PinKeys, PinMismatch, ServerJudgement, ServerPins, TrustOnFirstUse } from '../api/client';

/**
 * What a time server or a name server is held to, as the pages edit it.
 *
 * Apart from the pages, because this is the part that decides what the
 * node is told - and it is told a whole list of servers at a time, so a
 * pin this gets wrong is a pin gone from a server nobody touched. The pages
 * around it only draw and ask.
 *
 * The vehicle's and the charging station's pages hold their servers to pins
 * the same way, from the same rules.
 */


/** What a server is held to, as a dialog edits it. */
export interface PinsDraft {
    /** The certificates it may show, any one of them. */
    certificates:     string[];
    /** The roots its chain may end at, any one of them. */
    roots:            string[];
    onMismatch:       PinMismatch;
    trustOnFirstUse:  TrustOnFirstUse | null;
    /**
     * The group of roots its chain has to end at - the TLS roots of the store
     * marked "ntsca-<group>" or "dnsca-<group>" - or null for none. Optional,
     * so that a page that never heard of groups still makes a draft.
     */
    rootGroup?:       string | null;
}


/** The most fingerprints of one kind one server may be held to: the node's own limit. */
export const maxPins = 16;

/** The longest name of a group of roots: the node's own limit. */
export const maxRootGroupLength = 24;


/** Every key an entry says what its server is held to with. */
const pinKeys = [ 'certificateFingerprint', 'certificateFingerprints',
                  'rootFingerprint',        'rootFingerprints',
                  'onMismatch',             'trustOnFirstUse',
                  'rootGroup' ] as const;


/** Held to nothing beyond what every server is held to. */
export function noPins(): PinsDraft {
    return { certificates: [], roots: [], onMismatch: 'refuse', trustOnFirstUse: null, rootGroup: null };
}


/**
 * A SHA-256 fingerprint in the form the node keeps it - 64 hexadecimal
 * digits in lower case - or null where it is not one.
 *
 * Taken the ways it is written down: with colons, spaces or dashes between
 * the bytes or nothing at all, and after the "SHA256 Fingerprint=" that
 * openssl puts in front of it. Never shorter than the whole of it: a pin on
 * part of a fingerprint is a pin on every certificate sharing that part.
 */
export function normalisedFingerprint(text: string): string | null {

    const written = text.includes('=') ? text.slice(text.lastIndexOf('=') + 1) : text;
    const digits  = written.trim().replace(/[:\s-]/g, '');

    return /^[0-9a-fA-F]{64}$/.test(digits) ? digits.toLowerCase() : null;

}


/** What the pin of a key begins with, as the node keeps it. */
export const keyPinPrefix = 'spki:';


/**
 * Whether a pin, as the node keeps it, is the pin of a key rather than the
 * fingerprint of a certificate.
 */
export function isKeyPin(pin: string): boolean {
    return pin.toLowerCase().startsWith(keyPinPrefix);
}


/**
 * A pin in the form the node keeps it, or null where it is none: the
 * fingerprint of a certificate - see normalisedFingerprint - or the pin of a
 * key, "spki:" and the 64 hexadecimal digits of the SHA-256 over its
 * SubjectPublicKeyInfo.
 *
 * The pin of a key is written "spki:" and its digits, with or without colons,
 * or the way curl and a browser's pin list write it: "sha256//" and the
 * base64 of its 32 bytes. Hexadecimal digits alone are a fingerprint, as they
 * always were - both are a SHA-256, and only the way it is written tells
 * them apart.
 */
export function normalisedPin(text: string): string | null {

    const written = text.trim();

    if (isKeyPin(written)) {

        const digits = written.slice(keyPinPrefix.length).trim().replace(/[:\s-]/g, '');

        return /^[0-9a-fA-F]{64}$/.test(digits) ? keyPinPrefix + digits.toLowerCase() : null;

    }

    if (written.toLowerCase().startsWith('sha256//')) {

        const base64 = written.slice('sha256//'.length);

        // 32 bytes are 43 characters and one '='.
        if (!/^[A-Za-z0-9+/]{43}=$/.test(base64))
            return null;

        const bytes = atob(base64);

        return bytes.length === 32
                   ? keyPinPrefix + Array.from(bytes, byte => byte.charCodeAt(0).toString(16).padStart(2, '0')).join('')
                   : null;

    }

    return normalisedFingerprint(written);

}


/**
 * The pins somebody typed or pasted, one to a line, each once - fingerprints
 * and pins of keys alike - and what was not one, as it was written, so that
 * it can be said which line is wrong rather than that something is.
 */
export function parseFingerprints(text: string): { fingerprints: string[]; wrong: string[] } {

    const fingerprints: string[] = [];
    const wrong:        string[] = [];

    for (const line of text.split(/[\r\n,;]+/)) {

        const written = line.trim();

        if (written.length === 0)
            continue;

        const fingerprint = normalisedPin(written);

        if (fingerprint === null)
            wrong.push(written);

        else if (!fingerprints.includes(fingerprint))
            fingerprints.push(fingerprint);

    }

    return { fingerprints, wrong };

}


/** A list of fingerprints, each once and in the node's form where it is one. */
function unique(fingerprints: readonly (string | null | undefined)[]): string[] {

    const result: string[] = [];

    for (const written of fingerprints) {

        if (written === null || written === undefined || written.trim().length === 0)
            continue;

        const fingerprint = normalisedFingerprint(written) ?? written.trim();

        if (!result.includes(fingerprint))
            result.push(fingerprint);

    }

    return result;

}


/** What the node says a server is held to, as a draft - nothing, where it says null. */
export function draftOf(heldTo: ServerPins | null | undefined): PinsDraft {

    if (heldTo === null || heldTo === undefined)
        return noPins();

    return {
        certificates:     unique(heldTo.certificates ?? [ heldTo.certificate ]),
        roots:            unique(heldTo.roots        ?? [ heldTo.root ]),
        onMismatch:       heldTo.onMismatch      ?? 'refuse',
        trustOnFirstUse:  heldTo.trustOnFirstUse ?? null,
        rootGroup:        heldTo.rootGroup       ?? null
    };

}


/**
 * What an entry says its server is held to, in whichever keys it says it -
 * one of a kind and several of a kind add up, as they do in the file.
 */
export function pinsIn(entry: PinKeys): PinsDraft {

    return {
        certificates:     unique([ entry.certificateFingerprint, ...(entry.certificateFingerprints ?? []) ]),
        roots:            unique([ entry.rootFingerprint,        ...(entry.rootFingerprints        ?? []) ]),
        onMismatch:       entry.onMismatch      ?? 'refuse',
        trustOnFirstUse:  entry.trustOnFirstUse ?? null,
        rootGroup:        entry.rootGroup       ?? null
    };

}


/** Whether a draft holds a server to a fingerprint. */
export function isPinned(draft: PinsDraft): boolean {
    return draft.certificates.length > 0 || draft.roots.length > 0;
}


/** Whether a draft says anything at all: a fingerprint, a group of roots, or one to learn. */
export function saysAnything(draft: PinsDraft): boolean {
    return isPinned(draft) || (draft.rootGroup ?? null) !== null || draft.trustOnFirstUse !== null;
}


/**
 * A draft in the keys an entry says it with - and only what it says: a server
 * held to nothing has none of them, which is how the file says it.
 *
 * One fingerprint of a kind under the singular key and several under the
 * plural, as the node writes them itself. What a mismatch comes to only
 * where it is not what a pin means anyway, and only where there is something
 * to mismatch: the node refuses it on a server held to nothing, because
 * somebody who wrote it believes the server to be held to something.
 */
export function keysOf(draft: PinsDraft): PinKeys {

    const keys:          PinKeys = {};
    const certificates   = unique(draft.certificates);
    const roots          = unique(draft.roots);

    if      (certificates.length === 1)  keys.certificateFingerprint   = certificates[0];
    else if (certificates.length >  1)   keys.certificateFingerprints  = certificates;

    if      (roots.length === 1)         keys.rootFingerprint          = roots[0];
    else if (roots.length >  1)          keys.rootFingerprints         = roots;

    const something = certificates.length > 0 || roots.length > 0 || draft.trustOnFirstUse !== null;

    if (draft.onMismatch !== 'refuse' && something)
        keys.onMismatch = draft.onMismatch;

    if (draft.trustOnFirstUse !== null)
        keys.trustOnFirstUse = draft.trustOnFirstUse;

    // A group is no pin: what a mismatch comes to is not said for it alone.
    if (draft.rootGroup)
        keys.rootGroup = draft.rootGroup;

    return keys;

}


/**
 * The entry with what its server is held to replaced by the draft - every key
 * of the old pins taken out first, so that a pin written once in the singular
 * does not survive beside the same pins written again in the plural.
 *
 * A new entry rather than the old one changed: the old one is what the
 * node still has.
 */
export function withPins<T extends PinKeys>(entry: T, draft: PinsDraft): T {

    const stripped = Object.fromEntries(Object.entries(entry).
                                               filter(([ key ]) => !(pinKeys as readonly string[]).includes(key)));

    return { ...stripped, ...keysOf(draft) } as T;

}


/**
 * What a server was shown held to, in the keys an entry says it with - sent
 * back as the entry's "pinsAsShown", so that the node changes only what
 * was changed on the page.
 *
 * The page sends the whole list, from what it loaded, and a server that
 * learned its root on first use while the page was open is held to it by
 * then, without the page having shown it. Measured so: the save of another
 * server's priority took that root out of the file and out of effect. Told
 * what the page showed, the node keeps it - and still takes away a pin
 * that was shown and is not sent.
 */
export function asShown(heldTo: ServerPins | null | undefined): PinKeys {
    return keysOf(draftOf(heldTo));
}


/** The entry with what the page showed its server held to beside it - see asShown. */
export function withAsShown<T extends { pinsAsShown?: PinKeys }>(entry: T, heldTo: ServerPins | null | undefined): T {
    return { ...entry, pinsAsShown: asShown(heldTo) };
}


/**
 * What a dialog's fields say a server is held to - or the one sentence that
 * says what is wrong with them, naming the line that is.
 *
 * @param fields  the two lists of fingerprints as they were typed, the two
 *                choices as the dialog's lists hand them over, and the group
 *                of roots as it was typed - absent from a dialog without it.
 */
export function readPins(fields: { certificates: string; roots: string; onMismatch: string; trustOnFirstUse: string; rootGroup?: string }):
    { draft: PinsDraft; error?: undefined } | { draft?: undefined; error: string } {

    const certificates  = parseFingerprints(fields.certificates);
    const roots         = parseFingerprints(fields.roots);
    const wrong         = [ ...certificates.wrong, ...roots.wrong ];

    if (wrong.length > 0)
        return { error: `'${wrong[0]}' is not a SHA-256 fingerprint - 64 hexadecimal digits, with or without colons between them - ` +
                        `and not the pin of a key either: 'spki:' and 64 hexadecimal digits, or 'sha256//' and the base64 of 32 bytes.` };

    if (certificates.fingerprints.length > maxPins || roots.fingerprints.length > maxPins)
        return { error: `A server is held to at most ${maxPins} certificates and ${maxPins} roots.` };

    const rootGroup        = (fields.rootGroup ?? '').trim();

    if (rootGroup.length > 0 && !new RegExp(`^[A-Za-z0-9_-]{1,${maxRootGroupLength}}$`).test(rootGroup))
        return { error: `'${rootGroup}' cannot name a group of roots: up to ${maxRootGroupLength} letters, digits, '-' or '_'.` };

    const onMismatch       = fields.onMismatch === 'record' || fields.onMismatch === 'accept' ? fields.onMismatch : 'refuse';
    const trustOnFirstUse  = fields.trustOnFirstUse === 'root' || fields.trustOnFirstUse === 'certificate' ? fields.trustOnFirstUse : null;

    return {
        draft: {
            certificates:  certificates.fingerprints,
            roots:         roots.fingerprints,
            onMismatch,
            trustOnFirstUse,
            rootGroup:     rootGroup.length > 0 ? rootGroup : null
        }
    };

}


/** What the certificate store has to offer a server's dialog. */
export interface StoreOffers {
    /** The TLS roots a chain of this service may end at. */
    roots:         Certificate[];
    /** The server certificates kept for this service. */
    certificates:  Certificate[];
    /** The TLS identities the node may show as a client, those that cannot be shown right now with them. */
    identities:    Certificate[];
    /** What the store calls a fingerprint, whatever it keeps it as. */
    nameOf:        (fingerprint: string) => string | undefined;
}

/**
 * The roots and server certificates the store keeps for a service, to be
 * picked rather than typed: only the ones that are switched on and inside
 * their validity, and only the ones for this service or for every use - a
 * root uploaded for the name servers alone is not offered to a time server,
 * because it was uploaded to vouch for no time.
 *
 * @param service  "dns" or "nts".
 */
export function offersOf(store: CertificateStore, service: string): StoreOffers {

    const forService  = (entry: Certificate) => entry.usable &&
                                                (entry.usages === null || entry.usages === undefined || entry.usages.includes(service));

    const names       = new Map(Object.values(store.certificates ?? {}).flat().
                                       map(entry => [ entry.thumbprint.toLowerCase(), entry.label ] as const));

    return {
        roots:         (store.certificates?.tlsRoot   ?? []).filter(forService),
        certificates:  (store.certificates?.tlsServer ?? []).filter(forService),
        identities:     store.certificates?.tlsIdentity ?? [],
        nameOf:        fingerprint => names.get(fingerprint.toLowerCase())
    };

}


/**
 * A fingerprint short enough for a row: its first sixteen digits, which is
 * also the handle the certificate store calls a certificate by.
 */
export function shortFingerprint(fingerprint: string): string {

    // The pin of a key keeps saying that it is one.
    const length = isKeyPin(fingerprint) ? keyPinPrefix.length + 16 : 16;

    return fingerprint.length > length ? `${fingerprint.slice(0, length)}…` : fingerprint;

}


/**
 * What a draft holds a server to, in words - "root ISRG Root X1 or
 * 1a2b3c4d5e6f7a8b…, refused otherwise" - or null where it holds it to
 * nothing and learns nothing.
 *
 * @param nameOf  what the certificate store calls a fingerprint, where it has
 *                it; the fingerprint's first digits otherwise.
 */
export function pinsText(draft:   PinsDraft,
                         nameOf:  (fingerprint: string) => string | undefined = () => undefined): string | null {

    const named   = (fingerprints: string[]) => fingerprints.map(fingerprint => nameOf(fingerprint) ?? shortFingerprint(fingerprint)).join(' or ');
    const parts:  string[] = [];

    if (draft.rootGroup)
        parts.push(`a root of group ${draft.rootGroup}`);

    if (draft.certificates.length > 0)
        parts.push(`certificate ${named(draft.certificates)}`);

    if (draft.roots.length > 0)
        parts.push(`root ${named(draft.roots)}`);

    // What it will learn only while it has not learned it yet: once it has,
    // what it learned is one of the pins above.
    const learning = draft.trustOnFirstUse === 'root'        && draft.roots.length        === 0 ||
                     draft.trustOnFirstUse === 'certificate' && draft.certificates.length === 0;

    if (learning)
        parts.push(`its ${draft.trustOnFirstUse} once it is first believed`);

    if (parts.length === 0)
        return null;

    // What a mismatch comes to is said of pins: a chain outside its group is
    // refused, whatever it says.
    if (parts.length === 1 && draft.rootGroup)
        return parts[0];

    const otherwise = draft.onMismatch === 'record' ? ', recorded otherwise'
                    : draft.onMismatch === 'accept' ? ', accepted otherwise'
                    :                                 ', refused otherwise';

    return parts.join(' and ') + otherwise;

}


/** What the node made of a server's certificate, in a few words. */
export function outcomeText(outcome: JudgementOutcome): string {

    switch (outcome) {
        case 'accepted':       return 'believed';
        case 'recorded':       return 'used, although not what it is held to - recorded';
        case 'tolerated':      return 'used, although not what it is held to';
        case 'pinMismatch':    return 'refused: not what it is held to';
        case 'untrusted':      return 'refused: chains to no root that is trusted';
        case 'wrongName':      return 'refused: not issued for its name';
        case 'noCertificate':  return 'refused: showed no certificate';
    }

}


/**
 * How a judgement looks: fine, worth a look, or wrong. A server believed with
 * another certificate than before is worth a look although it was believed -
 * that is exactly what nobody would otherwise notice.
 */
export function outcomeTone(judgement: ServerJudgement): 'ok' | 'warn' | 'bad' {

    if (!judgement.accepted)
        return 'bad';

    return judgement.outcome === 'accepted' && judgement.previously === null ? 'ok' : 'warn';

}
