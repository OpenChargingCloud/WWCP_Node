import type { AnotherConnection, ConnectionState, StationConnection } from '../api/connections';
import { nodeNoun } from '../settings';

/**
 * What the Connections page says beside a connection about where it stands.
 *
 * Apart from the page, because this is the part that has to be right when
 * nobody is looking: the page is where somebody finds out whether this station
 * is on its back end, and it is believed. So what is said here is what the
 * station said, and nothing it did not - "since" and "next" are counted on the
 * station's clock, which the browser's need not agree with, and a connection
 * changed on the page is said to be connected as it was, which it is for the
 * moment it takes the station to hang it up and connect to it as it is now.
 */


/** How a state is marked: the colours of the chips on the other pages. */
export type Tone = 'on' | 'warn' | 'bad' | '';

/** One connection's line, ready to be drawn. */
export interface StateLine {
    /** The word in the chip. */
    chip:   string;
    tone:   Tone;
    /** Since when, and while it is tried again, when next - in words. */
    when:   string;
    /** What the station said when it came to stand there, as it said it. */
    said:   string;
    /** What somebody looking at a connection changed since the start needs to know. */
    notes:  string[];
    /** What its far end said of another connection of this node's identity, where it said anything worth a warning. */
    warning?:  string;
}


/**
 * How long, in the words somebody would use, from the station's clock.
 *
 * @param from  the earlier moment.
 * @param to    the later one.
 */
export function between(from: string, to: string): string {

    const seconds = Math.max(0, Math.round((Date.parse(to) - Date.parse(from)) / 1000));

    if (Number.isNaN(seconds))
        return '';

    if (seconds <     60)  return `${seconds} s`;
    if (seconds <   3600)  return `${Math.floor(seconds /    60)} min`;
    if (seconds <  86400)  return `${Math.floor(seconds /  3600)} h ${Math.floor(seconds % 3600 / 60)} min`;

    return `${Math.floor(seconds / 86400)} d ${Math.floor(seconds % 86400 / 3600)} h`;

}


/**
 * Where a connection stands, or null where there is nothing to say: one that
 * is only written down was never meant to be connected to, and the page says that
 * already.
 *
 * @param entry  the connection as it is written down now.
 * @param state  what the station says became of it, if it connected to it.
 * @param now    the station's clock when it said so.
 */
export function stateLine(entry:  Pick<StationConnection, 'url' | 'ocppVersion' | 'autoConnect'> & Pick<Partial<StationConnection>, 'inbound'>,
                          state:  ConnectionState | undefined,
                          now:    string): StateLine | null {

    if (state === undefined)
        return entry.inbound === true
                   ? null
             : entry.autoConnect
                   ? {
                         chip:   'not connected yet',
                         tone:   '',
                         when:   '',
                         said:   'Not connected yet: it was written down, or set to connect by itself, a moment ago, ' +
                                 `and is connected as soon as this ${nodeNoun()} has taken the change.`,
                         notes:  []
                     }
                   : null;

    const since  = `for ${between(state.since, now)}`;

    const next   = state.nextAttemptAt === undefined
                       ? ''
                       : Date.parse(state.nextAttemptAt) > Date.parse(now)
                             ? `; attempt ${state.attempt ?? '?'} in ${between(now, state.nextAttemptAt)}`
                             : `; attempt ${state.attempt ?? '?'} is being made`;

    const [ chip, tone, when ] = ((): [ string, Tone, string ] => {
        switch (state.status) {
            case 'connected':   return [ 'connected',    'on',   since ];
            case 'lost':        return [ 'lost',         'warn', `${since}, and tried again by itself${next}` ];
            case 'trying':      return [ 'not reached',  'warn', `${since}, and tried again by itself${next}` ];
            case 'refused':     return [ 'refused',      'bad',  `${since}, and not tried again` ];
            case 'notConnected':  return [ 'not connected',  'bad',  since ];
            case 'standby':     return [ 'in reserve',   '',     since ];
            case 'waiting':     return [ 'waiting',      '',     since ];
            case 'awaitingConfirmation':
                                return [ 'awaiting confirmation', 'warn', `${since}, and not tried again until an admin confirms the key of its server` ];
            default:            return [ 'failed',       'bad',  `${since}, and not tried again` ];
        }
    })();

    const notes: string[] = [];

    if (entry.inbound === true) {
        // Nothing of it is connected to from here: what is said of it is all there is to say.
    }

    else if (state.url !== entry.url || state.ocppVersion !== entry.ocppVersion)
        notes.push(`Connected to ${state.url} (${state.ocppVersion}). ` +
                   `It is hung up and reconnected as written here now, as soon as this ${nodeNoun()} has taken the change.`);

    if (entry.inbound !== true && !entry.autoConnect && (state.status === 'connected' || state.status === 'lost' || state.status === 'trying'))
        notes.push(`No longer set to connect by itself. It is hung up as soon as this ${nodeNoun()} has taken the change.`);

    return state.anotherConnection === undefined
               ? { chip, tone, when, said: state.said, notes }
               : { chip, tone, when, said: state.said, notes, warning: anotherConnectionWarning(state.anotherConnection, now) };

}


/**
 * The warning beside a connection whose far end said that another connection
 * of this node's identity took its place, or kept it out (white paper "EVQI
 * Transport", section 12.6).
 *
 * Said as what it may be, and not as what it is: from here a stolen password
 * looks the same as a copy of this node, or one it replaced that is still
 * switched on. Its back end sees the address of the other connection, and so is
 * where to look. And it stays when the connection is back: what happened
 * happened, and somebody arriving later is the one who needs to know.
 *
 * @param another  what the far end said, as the station sent it.
 * @param now      the station's clock when it said so.
 */
export function anotherConnectionWarning(another: AnotherConnection, now: string): string {

    const ago   = `${between(another.at, now)} ago`;

    const what  = another.signal === 'superseded'
                      ? `${ago}, its back end closed this connection with 4000: another connection of this ${nodeNoun()}'s identity took its place.`
                      : `Its back end refused this connection ${another.refusalsInARow} times in a row (${another.refused}), the last ${ago}: ` +
                        `another connection of this ${nodeNoun()}'s identity was alive there.`;

    return `${what} Either another ${nodeNoun()} connects as this one - a copy of it, or one it replaced that is still switched on - ` +
           `or somebody else has its credentials. Its back end sees the address of the other connection. ` +
           `This stays here until this ${nodeNoun()} starts again, or the connection is changed.`;

}


/**
 * The connections this station made that are no longer written down.
 *
 * A connection removed on the page is hung up at once, but not in the same
 * moment, so for the time in between the station may still be on a back end
 * that the page no longer mentions. They are listed rather than left out.
 *
 * @param connections  what is written down now.
 * @param states       what the station says of what it connected to.
 */
export function noLongerWrittenDown(connections:  Pick<StationConnection, 'id'>[],
                                    states:       Record<string, ConnectionState>): [ string, ConnectionState ][] {

    const written = new Set(connections.map(connection => connection.id));

    return Object.entries(states).filter(([ id ]) => !written.has(id));

}
