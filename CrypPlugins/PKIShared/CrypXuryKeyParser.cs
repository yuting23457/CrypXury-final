using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace CrypTool.Plugins.PKIShared
{
    /// <summary>
    /// 將 CrypXury 教學用 key text 還原成 .NET RSA/ECDSA key parameters。
    /// 此類別只解析既有 CrypXury key 文字，不輸出或記錄 private key 內容。
    /// </summary>
    public static class CrypXuryKeyParser
    {
        public static bool TryParseRsaPublicKey(
            string keyText,
            out RSAParameters parameters,
            out string message)
        {
            parameters = new RSAParameters();
            return TryParseRsaKey(keyText, false, out parameters, out message);
        }

        public static bool TryParseRsaPrivateKey(
            string keyText,
            out RSAParameters parameters,
            out string message)
        {
            parameters = new RSAParameters();
            return TryParseRsaKey(keyText, true, out parameters, out message);
        }

        public static bool TryParseEcdsaPublicKey(
            string keyText,
            out ECParameters parameters,
            out string message)
        {
            parameters = new ECParameters();
            return TryParseEcdsaKey(keyText, false, out parameters, out message);
        }

        public static bool TryParseEcdsaPrivateKey(
            string keyText,
            out ECParameters parameters,
            out string message)
        {
            parameters = new ECParameters();
            return TryParseEcdsaKey(keyText, true, out parameters, out message);
        }

        private static bool TryParseRsaKey(
            string keyText,
            bool requirePrivate,
            out RSAParameters parameters,
            out string message)
        {
            parameters = new RSAParameters();

            try
            {
                if (string.IsNullOrWhiteSpace(keyText))
                {
                    message = "RSA key text is empty.";
                    return false;
                }

                if (keyText.IndexOf("CRYPXURY RSA", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    message = "Input is not a CrypXury RSA key.";
                    return false;
                }

                if (requirePrivate &&
                    keyText.IndexOf("PRIVATE KEY", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    message = "CrypXury RSA private key is required.";
                    return false;
                }

                Dictionary<string, string> values = ParseKeyValues(keyText);
                parameters.Modulus = DecodeRequired(values, "Modulus");
                parameters.Exponent = DecodeRequired(values, "Exponent");

                if (requirePrivate)
                {
                    parameters.D = DecodeRequired(values, "D");
                    parameters.P = DecodeRequired(values, "P");
                    parameters.Q = DecodeRequired(values, "Q");
                    parameters.DP = DecodeRequired(values, "DP");
                    parameters.DQ = DecodeRequired(values, "DQ");
                    parameters.InverseQ = DecodeRequired(values, "InverseQ");
                }

                message = requirePrivate
                    ? "CrypXury RSA private key parsed."
                    : "CrypXury RSA public key parsed.";
                return true;
            }
            catch (Exception ex)
            {
                parameters = new RSAParameters();
                message = "RSA key parse failed: " + ex.Message;
                return false;
            }
        }

        private static bool TryParseEcdsaKey(
            string keyText,
            bool requirePrivate,
            out ECParameters parameters,
            out string message)
        {
            parameters = new ECParameters();

            try
            {
                if (string.IsNullOrWhiteSpace(keyText))
                {
                    message = "ECDSA key text is empty.";
                    return false;
                }

                if (keyText.IndexOf("CRYPXURY ECDSA", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    message = "Input is not a CrypXury ECDSA key.";
                    return false;
                }

                if (requirePrivate &&
                    keyText.IndexOf("PRIVATE KEY", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    message = "CrypXury ECDSA private key is required.";
                    return false;
                }

                Dictionary<string, string> values = ParseKeyValues(keyText);
                string curveName = values.ContainsKey("Curve")
                    ? values["Curve"]
                    : "P256";

                parameters.Curve = GetCurve(curveName);
                parameters.Q = new ECPoint
                {
                    X = DecodeRequired(values, "QX"),
                    Y = DecodeRequired(values, "QY")
                };

                if (requirePrivate)
                {
                    parameters.D = DecodeRequired(values, "D");
                }

                message = requirePrivate
                    ? "CrypXury ECDSA private key parsed."
                    : "CrypXury ECDSA public key parsed.";
                return true;
            }
            catch (Exception ex)
            {
                parameters = new ECParameters();
                message = "ECDSA key parse failed: " + ex.Message;
                return false;
            }
        }

        private static Dictionary<string, string> ParseKeyValues(string text)
        {
            Dictionary<string, string> values =
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (string rawLine in text.Replace("\r", "").Split('\n'))
            {
                string line = rawLine.Trim();
                Match match =
                    Regex.Match(line, @"^(?<key>[A-Za-z0-9]+):\s*(?<value>.*)$");

                if (match.Success)
                {
                    values[match.Groups["key"].Value] =
                        match.Groups["value"].Value.Trim();
                }
            }

            return values;
        }

        private static byte[] DecodeRequired(
            Dictionary<string, string> values,
            string key)
        {
            if (!values.ContainsKey(key))
            {
                throw new InvalidOperationException(
                    "Missing key parameter: " + key);
            }

            return Convert.FromBase64String(values[key]);
        }

        private static ECCurve GetCurve(string curveName)
        {
            switch ((curveName ?? "").Trim().ToUpperInvariant())
            {
                case "P384":
                    return ECCurve.NamedCurves.nistP384;

                case "P521":
                    return ECCurve.NamedCurves.nistP521;

                default:
                    return ECCurve.NamedCurves.nistP256;
            }
        }
    }
}
