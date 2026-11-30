import { messageServerAPI as api, type MessageServer } from '../api/messageServer';
import { loginServer } from '../settings';
import { toURL } from '../../basePath';
import type { Page } from '../../router';
import { reloadButton, shell } from '../../shell';
import { errorMessage } from '../../ui';
import { html, render, repeat } from '../../view';

/** How a client may authenticate, in a few words. */
const IN_WORDS: Record<string, string> = {
    httpAuthWithoutTLS:    'a password, without TLS',
    httpAuthOverTLS:       'a password, over TLS',
    tlsClientCertificate:  'a TLS client certificate'
};

/** "partner" and "partners", where a page says it at the start of a sentence: "Partners". */
function capitalised(Text: string): string {
    return Text.length > 0 ? Text[0].toUpperCase() + Text.slice(1) : Text;
}

/**
 * A message server of the node, as it is - the WebSocket server whoever
 * speaks a protocol of messages with the node connects to, over a WebSocket
 * or SSH: whether it listens, how one may sign in, and who is connected now.
 * OCPI at a roaming hub or an EMSP; which server, and what signs in at it, is
 * what loginServer() says.
 *
 * Read-only: the server is changed in its section of the file, and the node
 * started again. Who may connect is changed on the pages beside it - the
 * logins, the accepted chains and the connections, which are every WebSocket
 * server's pages.
 */
export const messageServerPage: Page = {

    title: () => `${capitalised(loginServer().logins)} that connect`,

    render({ root }) {

        const ws      = loginServer();

        const content = shell(root, {
            active:    ws.page,
            title:     `${capitalised(ws.logins)} that connect`,
            subtitle:  `the WebSocket server of ${ws.protocol} they connect to, and who is connected.`,
            actions:   reloadButton(() => load())
        });

        render(content, html`<div class="loading">Loading ...</div>`);

        let cancelled = false;


        function draw(server: MessageServer): void {

            const configuration = server.configuration;

            render(content, html`

                <div class="cards">

                    <section class="card">

                        <h2><i class="fa-solid fa-server"></i> The server</h2>

                        <div class="kv">
                            <span class="k">Protocol</span>
                            <span class="v" id="message-server-protocol">${server.protocol} ${server.versions.join(', ')}</span>
                            <span class="k">WebSocket</span>
                            <span class="v" id="message-server-websocket">
                                ${server.state.running
                                      ? html`<span class="badge ok">listening</span> on port ${configuration.port ?? '-'}${server.state.tls ? ', over TLS' : ', without TLS'}`
                                      : configuration.enabled === true
                                            ? html`<span class="badge warn">switched on, not listening</span>`
                                            : html`<span class="badge">switched off</span>`}
                            </span>
                            <span class="k">SSH</span>
                            <span class="v" id="message-server-ssh">
                                ${server.state.ssh
                                      ? html`<span class="badge ok">served</span> on port ${server.state.sshPort ?? '-'}, as the subsystem <code>${server.sshSubsystem}</code>`
                                      : html`<span class="badge">not served</span>`}
                            </span>
                            <span class="k">Signing in</span>
                            <span class="v">${(configuration.clientAuthentication ?? []).map(way => IN_WORDS[way] ?? way).join(', ') || '-'}</span>
                            <span class="k">Revocation</span>
                            <span class="v">${configuration.checkCertificateRevocation ? 'a client certificate is checked against its CRL' : 'not checked'}</span>
                        </div>

                        <p class="hint">
                            Changed in the <code>${server.section}</code> section of the file, and started again.
                            Who may connect: the <a href="${toURL(ws.loginsPage)}">logins</a>,
                            the <a href="${toURL(ws.trustPage)}">accepted chains</a> and the
                            <a href="${toURL('/configuration/connections')}">connections</a> - a ${ws.login} is written down as
                            both, a connection that lets it in and a login it signs in with.
                        </p>

                    </section>

                    <section class="card">

                        <h2><i class="fa-solid fa-plug"></i> Connected now</h2>

                        ${server.connected.length === 0
                              ? html`<p class="muted" id="message-server-connected">No ${ws.login} is connected.</p>`
                              : html`<ul id="message-server-connected">${repeat(server.connected, login => login, login => html`<li><code>${login}</code></li>`)}</ul>`}

                    </section>

                </div>
            `);

        }


        async function load(): Promise<void> {

            try
            {

                const server = await api.get();

                if (!cancelled)
                    draw(server);

            }
            catch (problem)
            {
                if (!cancelled)
                    render(content, html`<div class="error-box">${errorMessage(problem)}</div>`);
            }

        }

        void load();

        return () => { cancelled = true; };

    }

};
