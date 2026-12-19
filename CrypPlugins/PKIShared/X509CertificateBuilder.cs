using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CrypTool.Plugins.PKIShared
{
    /// <summary>
    /// 使用 .NET CertificateRequest 建立真正的 X.509 v3 DER certificate。
    /// 此 builder 不取代 CrypXury 教學憑證，只提供標準 X.509 額外輸出。
    /// </summary>
    public static class X509CertificateBuilder
    {
        public static bool TryBuildEndEntityCertificateDer(
            string subject,
            string issuer,
            string subjectPublicKeyText,
            string caPrivateKeyText,
            string serialNumberHex,
            DateTime notBefore,
            DateTime notAfter,
            string hashAlgorithmName,
            string keyUsageText,
            string subjectPublicKeyAlgorithm,
            string caAlgorithm,
            out byte[] derBytes,
            out string message)
        {
            derBytes = new byte[0];

            try
            {
                X500DistinguishedName subjectName =
                    new X500DistinguishedName(NormalizeDistinguishedName(subject, false));
                X500DistinguishedName issuerName =
                    new X500DistinguishedName(NormalizeDistinguishedName(issuer, true));
                HashAlgorithmName hashAlgorithm =
                    GetHashAlgorithm(hashAlgorithmName);
                byte[] serialNumber =
                    ParseSerialNumber(serialNumberHex);

                using (CertificateRequestHolder requestHolder =
                    CreateCertificateRequest(
                        subjectName,
                        subjectPublicKeyText,
                        subjectPublicKeyAlgorithm,
                        hashAlgorithm,
                        keyUsageText))
                {
                    X509Certificate2 certificate;

                    if ((caAlgorithm ?? "").IndexOf("ECDSA", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        (caPrivateKeyText ?? "").IndexOf("CRYPXURY ECDSA PRIVATE KEY", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        ECParameters caParameters;
                        string caParseMessage;
                        if (!CrypXuryKeyParser.TryParseEcdsaPrivateKey(
                                caPrivateKeyText,
                                out caParameters,
                                out caParseMessage))
                        {
                            message = caParseMessage;
                            return false;
                        }

                        using (ECDsa caKey = ECDsa.Create(caParameters.Curve))
                        {
                            caKey.ImportParameters(caParameters);
                            X509SignatureGenerator generator =
                                X509SignatureGenerator.CreateForECDsa(caKey);
                            certificate =
                                requestHolder.Request.Create(
                                    issuerName,
                                    generator,
                                    new DateTimeOffset(notBefore.ToUniversalTime()),
                                    new DateTimeOffset(notAfter.ToUniversalTime()),
                                    serialNumber);
                        }
                    }
                    else
                    {
                        RSAParameters caParameters;
                        string caParseMessage;
                        if (!CrypXuryKeyParser.TryParseRsaPrivateKey(
                                caPrivateKeyText,
                                out caParameters,
                                out caParseMessage))
                        {
                            message = caParseMessage;
                            return false;
                        }

                        using (RSA caKey = RSA.Create())
                        {
                            caKey.ImportParameters(caParameters);
                            X509SignatureGenerator generator =
                                X509SignatureGenerator.CreateForRSA(
                                    caKey,
                                    RSASignaturePadding.Pkcs1);
                            certificate =
                                requestHolder.Request.Create(
                                    issuerName,
                                    generator,
                                    new DateTimeOffset(notBefore.ToUniversalTime()),
                                    new DateTimeOffset(notAfter.ToUniversalTime()),
                                    serialNumber);
                        }
                    }

                    derBytes = certificate.Export(X509ContentType.Cert);
                    message = "X.509 DER certificate created.";
                    return true;
                }
            }
            catch (Exception ex)
            {
                derBytes = new byte[0];
                message = "X.509 certificate creation failed: " + ex.Message;
                return false;
            }
        }

        private static CertificateRequestHolder CreateCertificateRequest(
            X500DistinguishedName subjectName,
            string subjectPublicKeyText,
            string subjectPublicKeyAlgorithm,
            HashAlgorithmName hashAlgorithm,
            string keyUsageText)
        {
            CertificateRequest request;
            IDisposable key;

            if ((subjectPublicKeyAlgorithm ?? "").IndexOf("ECDSA", StringComparison.OrdinalIgnoreCase) >= 0 ||
                (subjectPublicKeyText ?? "").IndexOf("CRYPXURY ECDSA PUBLIC KEY", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                ECParameters subjectParameters;
                string parseMessage;
                if (!CrypXuryKeyParser.TryParseEcdsaPublicKey(
                        subjectPublicKeyText,
                        out subjectParameters,
                        out parseMessage))
                {
                    throw new InvalidOperationException(parseMessage);
                }

                ECDsa subjectKey = ECDsa.Create(subjectParameters.Curve);
                subjectKey.ImportParameters(subjectParameters);
                key = subjectKey;
                request = new CertificateRequest(
                    subjectName,
                    subjectKey,
                    hashAlgorithm);
            }
            else
            {
                RSAParameters subjectParameters;
                string parseMessage;
                if (!CrypXuryKeyParser.TryParseRsaPublicKey(
                        subjectPublicKeyText,
                        out subjectParameters,
                        out parseMessage))
                {
                    throw new InvalidOperationException(parseMessage);
                }

                RSA subjectKey = RSA.Create();
                subjectKey.ImportParameters(subjectParameters);
                key = subjectKey;
                request = new CertificateRequest(
                    subjectName,
                    subjectKey,
                    hashAlgorithm,
                    RSASignaturePadding.Pkcs1);
            }

            request.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(
                    MapKeyUsage(keyUsageText),
                    true));
            request.CertificateExtensions.Add(
                new X509SubjectKeyIdentifierExtension(
                    request.PublicKey,
                    false));

            return new CertificateRequestHolder(request, key);
        }

        private static X509KeyUsageFlags MapKeyUsage(string keyUsageText)
        {
            X509KeyUsageFlags flags = 0;
            string value = keyUsageText ?? "";

            if (value.IndexOf("Digital Signature", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                flags |= X509KeyUsageFlags.DigitalSignature;
            }

            if (value.IndexOf("Key Encipherment", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                flags |= X509KeyUsageFlags.KeyEncipherment;
            }

            if (value.IndexOf("Certificate Signing", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                flags |= X509KeyUsageFlags.KeyCertSign;
            }

            return flags == 0
                ? X509KeyUsageFlags.DigitalSignature
                : flags;
        }

        private static HashAlgorithmName GetHashAlgorithm(string name)
        {
            switch ((name ?? "").Trim().ToUpperInvariant())
            {
                case "SHA384":
                    return HashAlgorithmName.SHA384;

                case "SHA512":
                    return HashAlgorithmName.SHA512;

                default:
                    return HashAlgorithmName.SHA256;
            }
        }

        private static byte[] ParseSerialNumber(string serialNumberHex)
        {
            string hex = (serialNumberHex ?? "").Trim();
            if (hex.Length == 0)
            {
                throw new InvalidOperationException("Serial Number is empty.");
            }

            if (hex.Length % 2 != 0)
            {
                hex = "0" + hex;
            }

            byte[] serial = new byte[hex.Length / 2];
            for (int i = 0; i < serial.Length; i++)
            {
                serial[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            }

            if (serial.Length == 0)
            {
                throw new InvalidOperationException("Serial Number has zero length.");
            }

            serial[0] &= 0x7F;
            return serial;
        }

        private static string NormalizeDistinguishedName(
            string value,
            bool issuerFallback)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return issuerFallback ? "CN=CrypXury CA" : "CN=CrypXury Subject";
            }

            string normalized = value.Trim();
            if (normalized.IndexOf("=") < 0)
            {
                return "CN=" + EscapeDnValue(normalized);
            }

            List<string> parts = new List<string>();
            string[] rawParts = normalized.Replace("\r", "").Split('\n');

            if (rawParts.Length == 1 && normalized.IndexOf(",") >= 0)
            {
                rawParts = normalized.Split(',');
            }

            foreach (string rawPart in rawParts)
            {
                string part = rawPart.Trim();
                if (part.Length == 0)
                {
                    continue;
                }

                int separator = part.IndexOf('=');
                if (separator <= 0 || separator == part.Length - 1)
                {
                    continue;
                }

                string name = NormalizeAttributeName(part.Substring(0, separator).Trim());
                string attributeValue = part.Substring(separator + 1).Trim();
                parts.Add(name + "=" + EscapeDnValue(attributeValue));
            }

            return parts.Count == 0
                ? "CN=" + EscapeDnValue(normalized)
                : string.Join(", ", parts.ToArray());
        }

        private static string NormalizeAttributeName(string name)
        {
            string upper = (name ?? "").Trim().ToUpperInvariant();
            switch (upper)
            {
                case "EMAIL":
                case "EMAILADDRESS":
                case "E":
                    return "E";

                case "CN":
                case "O":
                case "OU":
                case "C":
                case "L":
                case "S":
                case "ST":
                    return upper;

                default:
                    return upper.Length == 0 ? "CN" : upper;
            }
        }

        private static string EscapeDnValue(string value)
        {
            string escaped = (value ?? "").Replace("\\", "\\\\");
            escaped = escaped.Replace(",", "\\,");
            escaped = escaped.Replace("+", "\\+");
            escaped = escaped.Replace("\"", "\\\"");
            escaped = escaped.Replace("<", "\\<");
            escaped = escaped.Replace(">", "\\>");
            escaped = escaped.Replace(";", "\\;");

            if (escaped.StartsWith("#", StringComparison.Ordinal))
            {
                escaped = "\\" + escaped;
            }

            if (escaped.StartsWith(" ", StringComparison.Ordinal))
            {
                escaped = "\\" + escaped;
            }

            if (escaped.EndsWith(" ", StringComparison.Ordinal))
            {
                escaped = escaped.Substring(0, escaped.Length - 1) + "\\ ";
            }

            return escaped;
        }

        private sealed class CertificateRequestHolder : IDisposable
        {
            private readonly IDisposable key;

            public CertificateRequestHolder(
                CertificateRequest request,
                IDisposable key)
            {
                Request = request;
                this.key = key;
            }

            public CertificateRequest Request { get; private set; }

            public void Dispose()
            {
                if (key != null)
                {
                    key.Dispose();
                }
            }
        }
    }
}
