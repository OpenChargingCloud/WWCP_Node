/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP_Node <https://github.com/OpenChargingCloud/WWCP_Node>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Collections.Concurrent;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Connections
{

    /// <summary>
    /// The continuity tokens of a node's WebSocket connections, per endpoint (white paper "EVQI Transport",
    /// section 12.5; decision 22): the token the last 101 from an endpoint gave, presented on the next
    /// connection there, so that a server still holding the old connection open replaces it at once instead
    /// of probing it and refusing the node meanwhile. Kept on disk, so that a restart does not lose them.
    /// </summary>
    /// <remarks>
    /// An endpoint is the URL a connection is dialled at, as it is written. A token is no credential, but
    /// only the node is to know it: the file is the owner's alone, as the secrets beside it are.
    /// </remarks>
    public sealed class ContinuityTokenStore
    {

        #region Data

        /// <summary>
        /// The file the tokens are kept in, in the directory of the node's connections.
        /// </summary>
        public const String FileName = "continuityTokens.json";

        private readonly ConcurrentDictionary<String, String>  tokens  = new (StringComparer.Ordinal);
        private readonly Lock                                  writing = new ();
        private readonly Action<String>?                       complain;

        #endregion

        #region Properties

        /// <summary>
        /// The directory of the file, or null where the tokens are kept in memory alone.
        /// </summary>
        public String?  Directory    { get; }

        /// <summary>
        /// How many endpoints a token is kept for.
        /// </summary>
        public Int32    Count
            => tokens.Count;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The tokens kept in the given directory, read from its file where there is one - or kept in memory
        /// alone.
        /// </summary>
        /// <param name="Directory">The directory of the file, or null.</param>
        /// <param name="Complain">Told what could not be read or written, and why.</param>
        public ContinuityTokenStore(String?          Directory,
                                    Action<String>?  Complain   = null)
        {

            this.Directory  = Directory;
            this.complain   = Complain;

            if (Directory is null)
                return;

            var file = Path.Combine(Directory, FileName);

            if (!File.Exists(file))
                return;

            try
            {
                foreach (var (endpoint, token) in JObject.Parse(File.ReadAllText(file)))
                    if (token?.Type == JTokenType.String &&
                        token.Value<String>() is String text &&
                        WebSocketContinuity.IsWellFormed(text))
                    {
                        tokens[endpoint] = text;
                    }
            }
            catch (Exception e)
            {
                Complain?.Invoke($"'{FileName}' could not be read and is being ignored: {e.Message}");
            }

        }

        #endregion


        #region TokenFor(Endpoint)

        /// <summary>
        /// The token to present at the given endpoint, or null where none is kept.
        /// </summary>
        /// <param name="Endpoint">The URL a connection is dialled at.</param>
        public String? TokenFor(URL Endpoint)

            => tokens.TryGetValue(Endpoint.ToString(), out var token)
                   ? token
                   : null;

        #endregion

        #region Remember(Endpoint, Token)

        /// <summary>
        /// What the last 101 from the given endpoint gave: its token, or none - which forgets the one kept,
        /// as a token presented is used up either way.
        /// </summary>
        /// <param name="Endpoint">The URL a connection is dialled at.</param>
        /// <param name="Token">The token of the new connection, or null.</param>
        public void Remember(URL      Endpoint,
                             String?  Token)
        {

            var key     = Endpoint.ToString();
            var changed = WebSocketContinuity.IsWellFormed(Token)
                              ? !tokens.TryGetValue(key, out var kept) || kept != Token
                              : tokens.ContainsKey(key);

            if (!changed)
                return;

            lock (writing)
            {

                if (WebSocketContinuity.IsWellFormed(Token))
                    tokens[key] = Token!;
                else
                    tokens.TryRemove(key, out _);

                Save();

            }

        }

        #endregion

        #region (private) Save()

        private void Save()
        {

            if (Directory is null)
                return;

            var file       = Path.Combine(Directory, FileName);
            var temporary  = file + ".tmp";

            try
            {

                System.IO.Directory.CreateDirectory(Directory);

                File.Delete(temporary);

                OwnerOnlyFile.Write(temporary,
                                    new JObject(tokens.OrderBy(token => token.Key, StringComparer.Ordinal).
                                                       Select (token => new JProperty(token.Key, token.Value))).
                                        ToString(Formatting.Indented),
                                    complain);

                File.Move(temporary, file, overwrite: true);

            }
            catch (Exception e)
            {

                try
                {
                    if (File.Exists(temporary))
                        File.Delete(temporary);
                }
                catch
                { }

                complain?.Invoke($"'{FileName}' could not be written: {e.Message}");

            }

        }

        #endregion

    }

}
