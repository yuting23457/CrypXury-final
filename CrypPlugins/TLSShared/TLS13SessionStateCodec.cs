using System;
using System.Collections.Generic;
using System.Text;

namespace CrypTool.Plugins.TLSShared
{
    public sealed class TLS13SessionState
    {
        public int FormatVersion { get; internal set; }
        public int TlsVersion { get; internal set; }
        public int NegotiatedCipherSuiteCode { get; internal set; }
        public byte[] ClientApplicationKey { get; internal set; }
        public byte[] ClientApplicationIV { get; internal set; }
        public byte[] ServerApplicationKey { get; internal set; }
        public byte[] ServerApplicationIV { get; internal set; }
    }

    public static class TLS13SessionStateCodec
    {
        public const int CurrentFormatVersion = 1;
        public const string BeginMarker =
            "-----BEGIN CRYPXURY TLS 1.3 SESSION STATE-----";
        public const string EndMarker =
            "-----END CRYPXURY TLS 1.3 SESSION STATE-----";
        public const string SecurityWarning =
            "SENSITIVE TLS SESSION KEY MATERIAL - CRYPXURY EDUCATIONAL/TEST USE ONLY - NOT A STANDARD TLS FILE";

        private static readonly string[] RequiredFields =
        {
            "Format-Version",
            "Warning",
            "TLS-Version",
            "Cipher-Suite",
            "Client-Application-Key",
            "Client-Application-IV",
            "Server-Application-Key",
            "Server-Application-IV"
        };

        public static TLS13SessionState Create(
            int negotiatedCipherSuiteCode,
            byte[] clientApplicationKey,
            byte[] clientApplicationIv,
            byte[] serverApplicationKey,
            byte[] serverApplicationIv)
        {
            TLS13SessionState state = new TLS13SessionState
            {
                FormatVersion = CurrentFormatVersion,
                TlsVersion = TLS13Constants.Version,
                NegotiatedCipherSuiteCode = negotiatedCipherSuiteCode,
                ClientApplicationKey = Copy(clientApplicationKey),
                ClientApplicationIV = Copy(clientApplicationIv),
                ServerApplicationKey = Copy(serverApplicationKey),
                ServerApplicationIV = Copy(serverApplicationIv)
            };

            Validate(state);
            return state;
        }

        public static string Serialize(TLS13SessionState state)
        {
            Validate(state);

            StringBuilder builder = new StringBuilder();
            builder.AppendLine(BeginMarker);
            builder.AppendLine("Format-Version: " + state.FormatVersion);
            builder.AppendLine("Warning: " + SecurityWarning);
            builder.AppendLine(
                "TLS-Version: 0x" + state.TlsVersion.ToString("X4"));
            builder.AppendLine(
                "Cipher-Suite: 0x" +
                state.NegotiatedCipherSuiteCode.ToString("X4"));
            builder.AppendLine(
                "Client-Application-Key: " +
                ToUpperHex(state.ClientApplicationKey));
            builder.AppendLine(
                "Client-Application-IV: " +
                ToUpperHex(state.ClientApplicationIV));
            builder.AppendLine(
                "Server-Application-Key: " +
                ToUpperHex(state.ServerApplicationKey));
            builder.AppendLine(
                "Server-Application-IV: " +
                ToUpperHex(state.ServerApplicationIV));
            builder.AppendLine(EndMarker);
            return builder.ToString();
        }

        public static TLS13SessionState Parse(string text)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                throw new ArgumentException("Session-state file is empty.");
            }

            string normalized = text.Replace("\r\n", "\n");
            if (normalized.IndexOf('\r') >= 0)
            {
                throw new ArgumentException(
                    "Session-state file contains malformed line endings.");
            }

            string[] lines = normalized.Split(new[] { '\n' });
            int lineCount = lines.Length;
            if (lineCount > 0 && lines[lineCount - 1].Length == 0)
            {
                lineCount--;
            }

            if (lineCount < 2 || lines[0] != BeginMarker)
            {
                throw new ArgumentException(
                    "Session-state begin marker is missing or malformed.");
            }

            if (lines[lineCount - 1] != EndMarker)
            {
                throw new ArgumentException(
                    "Session-state end marker is missing or trailing content is present.");
            }

            if (lineCount != RequiredFields.Length + 2)
            {
                throw new ArgumentException(
                    "Session-state file has an unexpected number of fields.");
            }

            Dictionary<string, string> fields =
                new Dictionary<string, string>(StringComparer.Ordinal);
            for (int index = 1; index < lineCount - 1; index++)
            {
                string line = lines[index];
                int separator = line.IndexOf(": ", StringComparison.Ordinal);
                if (separator <= 0)
                {
                    throw new ArgumentException(
                        "Malformed session-state field at line " +
                        (index + 1) + ".");
                }

                string name = line.Substring(0, separator);
                string value = line.Substring(separator + 2);
                if (!IsRequiredField(name))
                {
                    throw new ArgumentException(
                        "Unknown session-state field: " + name + ".");
                }

                if (fields.ContainsKey(name))
                {
                    throw new ArgumentException(
                        "Duplicate session-state field: " + name + ".");
                }

                if (name != RequiredFields[index - 1])
                {
                    throw new ArgumentException(
                        "Session-state fields are not in the required order.");
                }

                fields.Add(name, value);
            }

            for (int index = 0; index < RequiredFields.Length; index++)
            {
                if (!fields.ContainsKey(RequiredFields[index]))
                {
                    throw new ArgumentException(
                        "Missing session-state field: " +
                        RequiredFields[index] + ".");
                }
            }

            int formatVersion = ParseDecimal(
                fields["Format-Version"],
                "Format-Version");
            if (formatVersion != CurrentFormatVersion)
            {
                throw new ArgumentException(
                    "Unsupported session-state format version.");
            }

            if (fields["Warning"] != SecurityWarning)
            {
                throw new ArgumentException(
                    "Session-state security warning is missing or malformed.");
            }

            TLS13SessionState state = new TLS13SessionState
            {
                FormatVersion = formatVersion,
                TlsVersion = ParseHexCode(
                    fields["TLS-Version"],
                    "TLS-Version"),
                NegotiatedCipherSuiteCode = ParseHexCode(
                    fields["Cipher-Suite"],
                    "Cipher-Suite"),
                ClientApplicationKey = ParseHex(
                    fields["Client-Application-Key"],
                    "Client-Application-Key"),
                ClientApplicationIV = ParseHex(
                    fields["Client-Application-IV"],
                    "Client-Application-IV"),
                ServerApplicationKey = ParseHex(
                    fields["Server-Application-Key"],
                    "Server-Application-Key"),
                ServerApplicationIV = ParseHex(
                    fields["Server-Application-IV"],
                    "Server-Application-IV")
            };

            Validate(state);
            return state;
        }

        public static void Validate(TLS13SessionState state)
        {
            if (state == null)
            {
                throw new ArgumentNullException("state");
            }

            if (state.FormatVersion != CurrentFormatVersion)
            {
                throw new ArgumentException(
                    "Unsupported session-state format version.");
            }

            if (state.TlsVersion != TLS13Constants.Version)
            {
                throw new ArgumentException(
                    "Session state must use TLS 1.3 (0x0304).");
            }

            TLS13CipherSuite suite = TLS13CipherSuiteInfo.FromCodePoint(
                state.NegotiatedCipherSuiteCode);
            TLS13CipherSuiteParameters parameters =
                TLS13CipherSuiteInfo.GetParameters(suite);

            RequireLength(
                state.ClientApplicationKey,
                parameters.KeyLength,
                "Client-Application-Key");
            RequireLength(
                state.ServerApplicationKey,
                parameters.KeyLength,
                "Server-Application-Key");
            RequireLength(
                state.ClientApplicationIV,
                parameters.IvLength,
                "Client-Application-IV");
            RequireLength(
                state.ServerApplicationIV,
                parameters.IvLength,
                "Server-Application-IV");
        }

        public static string ToUpperHex(byte[] value)
        {
            if (value == null)
            {
                throw new ArgumentNullException("value");
            }

            return BitConverter.ToString(value).Replace("-", "");
        }

        private static byte[] ParseHex(string value, string fieldName)
        {
            if (string.IsNullOrEmpty(value) || (value.Length & 1) != 0)
            {
                throw new ArgumentException(
                    fieldName + " is not valid hexadecimal data.");
            }

            byte[] result = new byte[value.Length / 2];
            for (int index = 0; index < result.Length; index++)
            {
                if ((value[index * 2] >= 'a' && value[index * 2] <= 'f') ||
                    (value[index * 2 + 1] >= 'a' &&
                     value[index * 2 + 1] <= 'f'))
                {
                    throw new ArgumentException(
                        fieldName + " must use uppercase hexadecimal data.");
                }

                int high = ParseHexNibble(value[index * 2]);
                int low = ParseHexNibble(value[index * 2 + 1]);
                if (high < 0 || low < 0)
                {
                    throw new ArgumentException(
                        fieldName + " is not valid hexadecimal data.");
                }

                result[index] = (byte)((high << 4) | low);
            }

            return result;
        }

        private static int ParseHexCode(string value, string fieldName)
        {
            if (value == null ||
                value.Length != 6 ||
                value[0] != '0' ||
                value[1] != 'x')
            {
                throw new ArgumentException(
                    fieldName + " must use the form 0x0000.");
            }

            byte[] bytes = ParseHex(value.Substring(2), fieldName);
            return (bytes[0] << 8) | bytes[1];
        }

        private static int ParseDecimal(string value, string fieldName)
        {
            int result;
            if (!int.TryParse(value, out result) || result < 0)
            {
                throw new ArgumentException(
                    fieldName + " is not a valid non-negative integer.");
            }

            return result;
        }

        private static int ParseHexNibble(char character)
        {
            if (character >= '0' && character <= '9')
            {
                return character - '0';
            }

            if (character >= 'A' && character <= 'F')
            {
                return character - 'A' + 10;
            }

            if (character >= 'a' && character <= 'f')
            {
                return character - 'a' + 10;
            }

            return -1;
        }

        private static bool IsRequiredField(string name)
        {
            for (int index = 0; index < RequiredFields.Length; index++)
            {
                if (RequiredFields[index] == name)
                {
                    return true;
                }
            }

            return false;
        }

        private static void RequireLength(
            byte[] value,
            int expectedLength,
            string fieldName)
        {
            if (value == null || value.Length != expectedLength)
            {
                throw new ArgumentException(
                    fieldName + " must be exactly " +
                    expectedLength + " bytes.");
            }
        }

        private static byte[] Copy(byte[] value)
        {
            if (value == null)
            {
                return null;
            }

            byte[] result = new byte[value.Length];
            Buffer.BlockCopy(value, 0, result, 0, value.Length);
            return result;
        }
    }
}
