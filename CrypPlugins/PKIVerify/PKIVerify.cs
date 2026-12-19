/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.PKIShared;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIVerify
{
    [PluginInfo(
        "PKI Certificate Verify",
        "Verify certificate authenticity",
        "PKIVerify/userdoc.xml",
        new[] { "PKIVerify/images/PKIcertificateVerify.png" }
    )]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class PKIVerify : ICrypComponent
    {
        private readonly PKIVerifySettings settings =
            new PKIVerifySettings();

        [PropertyInfo(Direction.InputData,
            "Certificate",
            "Certificate to verify",
            true)]
        public string Certificate { get; set; }

        [PropertyInfo(Direction.InputData,
            "CRL",
            "Certificate revocation list",
            false)]
        public string CRL { get; set; }

        [PropertyInfo(Direction.InputData,
            "OCSP Response",
            "OCSP certificate status response",
            false)]
        public string OCSPResponse { get; set; }

        private string _result;
        private string _detail;
        private string _validationChecklist;
        private readonly PKIVerifyPresentation presentation = new PKIVerifyPresentation();

        [PropertyInfo(Direction.OutputData,
            "Verify Result",
            "VALID or INVALID",
            false)]
        public string Result
        {
            get => _result;
            private set
            {
                _result = value;
                OnPropertyChanged("Result");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Detail",
            "Verification detail",
            false)]
        public string Detail
        {
            get => _detail;
            private set
            {
                _detail = value;
                OnPropertyChanged("Detail");
            }
        }

        [PropertyInfo(Direction.OutputData,
            "Validation Checklist",
            "Visual validation checklist",
            false)]
        public string ValidationChecklist
        {
            get => _validationChecklist;
            private set
            {
                _validationChecklist = value;
                OnPropertyChanged("ValidationChecklist");
            }
        }

        public void Execute()
        {
            Result = "UNVERIFIED";
            Detail = "";
            ValidationChecklist = "";
            presentation.UpdateChecklist(ValidationChecklist, Result);

            List<string> log = new List<string>();
            CertificateInfo certificateInfo;
            string parseMessage;

            if (IsCertificateNotIssued(Certificate))
            {
                Result = "SKIPPED";
                Detail =
                    "Verification skipped.\n" +
                    "Reason:\n" +
                    "Certificate was not issued because the Registration Authority rejected the request.";
                ValidationChecklist = Detail;
                presentation.UpdateChecklist(ValidationChecklist, Result);
                return;
            }

            if (string.IsNullOrWhiteSpace(Certificate))
            {
                AddLog(log, "Input", false, "No certificate provided");
                Detail = string.Join(Environment.NewLine, log);
                ValidationChecklist = Detail;
                presentation.UpdateChecklist(ValidationChecklist, Result);
                return;
            }

            bool parsed =
                CrypXuryCertificateParser.TryParse(
                    Certificate,
                    out certificateInfo,
                    out parseMessage);

            if (parsed)
            {
                parsed =
                    ValidateRequiredVerificationFields(
                        certificateInfo,
                        out parseMessage);
            }

            AddLog(log, "Certificate format", parsed, parseMessage);

            if (!parsed)
            {
                Detail = string.Join(Environment.NewLine, log);
                ValidationChecklist = Detail;
                presentation.UpdateChecklist(ValidationChecklist, Result);
                return;
            }

            string signatureMessage;
            bool signatureValid;

            try
            {
                signatureValid =
                    VerifyCertificateSignature(
                        certificateInfo,
                        out signatureMessage);
            }
            catch (Exception ex)
            {
                signatureValid = false;
                signatureMessage = ex.Message;
            }

            AddLog(log, "Certificate signature", signatureValid, signatureMessage);

            bool issuerValid = true;

            if (settings.StrictMode)
            {
                issuerValid =
                    certificateInfo.Issuer == settings.TrustedIssuer;
                AddLog(
                    log,
                    "Issuer verification",
                    issuerValid,
                    certificateInfo.Issuer);
            }
            else
            {
                AddLog(log, "Issuer verification", true, "Skipped by setting");
            }

            DateTime now = DateTime.UtcNow;
            bool validityValid =
                now >= certificateInfo.NotBefore.Value &&
                now <= certificateInfo.NotAfter.Value;
            AddLog(
                log,
                "Validity period",
                validityValid,
                certificateInfo.NotBefore.Value.ToString("u") +
                " to " +
                certificateInfo.NotAfter.Value.ToString("u"));

            bool keyUsageValid =
                string.IsNullOrWhiteSpace(settings.RequiredKeyUsage) ||
                (certificateInfo.KeyUsage ?? "").IndexOf(
                    settings.RequiredKeyUsage,
                    StringComparison.OrdinalIgnoreCase) >= 0;
            AddLog(
                log,
                "Key usage",
                keyUsageValid,
                certificateInfo.KeyUsage);

            bool basicConstraintsValid =
                settings.AllowCaCertificate ||
                !(certificateInfo.BasicConstraintsCa.HasValue &&
                  certificateInfo.BasicConstraintsCa.Value);
            AddLog(
                log,
                "Basic constraints",
                basicConstraintsValid,
                "CA=" +
                (certificateInfo.BasicConstraintsCa.HasValue &&
                 certificateInfo.BasicConstraintsCa.Value));

            bool crlValid = true;

            if (!string.IsNullOrWhiteSpace(CRL))
            {
                crlValid =
                    CRL.IndexOf(
                        "Revoked Serial: " + certificateInfo.SerialNumber,
                        StringComparison.OrdinalIgnoreCase) < 0;
                AddLog(
                    log,
                    "CRL revocation",
                    crlValid,
                    crlValid ? "Serial not listed" : "Serial revoked");
            }
            else
            {
                AddLog(log, "CRL revocation", true, "Skipped - no CRL input");
            }

            bool ocspValid = true;

            if (!string.IsNullOrWhiteSpace(OCSPResponse))
            {
                string ocspStatus = ExtractOcspStatus(OCSPResponse);

                if (ocspStatus == "GOOD")
                {
                    ocspValid = true;
                    AddLog(log, "OCSP status", true, "GOOD");
                }
                else if (ocspStatus == "REVOKED")
                {
                    ocspValid = false;
                    AddLog(log, "OCSP status", false, "REVOKED");
                }
                else if (ocspStatus == "UNKNOWN")
                {
                    ocspValid = false;
                    AddLog(
                        log,
                        "OCSP status",
                        false,
                        "UNKNOWN - responder could not determine certificate status");
                }
                else
                {
                    ocspValid = false;
                    AddLog(
                        log,
                        "OCSP status",
                        false,
                        "Malformed OCSP response - missing Certificate Status");
                }
            }
            else
            {
                AddLog(log, "OCSP status", true, "Skipped - no OCSP response");
            }

            bool valid =
                signatureValid &&
                issuerValid &&
                validityValid &&
                keyUsageValid &&
                basicConstraintsValid &&
                crlValid &&
                ocspValid;

            Result = valid ? "VALID" : "INVALID";
            AddLog(log, "Final certificate result", valid, Result);
            Detail = string.Join(Environment.NewLine, log);
            ValidationChecklist = Detail;
            presentation.UpdateChecklist(ValidationChecklist, Result);
        }

        private void AddLog(
            List<string> log,
            string step,
            bool ok,
            string detail)
        {
            log.Add((ok ? "[OK] " : "[FAIL] ") +
                    step + " - " + detail);
        }

        private bool VerifyCertificateSignature(
            CertificateInfo certificateInfo,
            out string message)
        {
            byte[] signedData =
                Encoding.UTF8.GetBytes(certificateInfo.SignedData);
            byte[] signature =
                Convert.FromBase64String(certificateInfo.Signature.Trim());

            if (certificateInfo.SignatureAlgorithm.Contains("RSA"))
            {
                RSAParameters parameters =
                    ParseRsaKey(certificateInfo.IssuerPublicKey);

                using (RSA rsa = RSA.Create())
                {
                    rsa.ImportParameters(parameters);
                    bool valid =
                        rsa.VerifyData(
                            signedData,
                            signature,
                            GetHashAlgorithm(certificateInfo.HashAlgorithm),
                            RSASignaturePadding.Pkcs1);

                    message = valid
                        ? "RSA CA signature is valid"
                        : "RSA CA signature is invalid";
                    return valid;
                }
            }

            if (certificateInfo.SignatureAlgorithm.Contains("ECDSA"))
            {
                ECParameters parameters =
                    ParseEcdsaKey(certificateInfo.IssuerPublicKey);

                using (ECDsa ecdsa = ECDsa.Create(parameters.Curve))
                {
                    ecdsa.ImportParameters(parameters);
                    bool valid =
                        ecdsa.VerifyData(
                            signedData,
                            signature,
                            GetHashAlgorithm(certificateInfo.HashAlgorithm));

                    message = valid
                        ? "ECDSA CA signature is valid"
                        : "ECDSA CA signature is invalid";
                    return valid;
                }
            }

            message = "Unsupported certificate signature algorithm";
            return false;
        }

        private bool ValidateRequiredVerificationFields(
            CertificateInfo certificateInfo,
            out string message)
        {
            if (string.IsNullOrWhiteSpace(certificateInfo.Issuer) ||
                string.IsNullOrWhiteSpace(certificateInfo.SerialNumber) ||
                string.IsNullOrWhiteSpace(certificateInfo.SignatureAlgorithm) ||
                string.IsNullOrWhiteSpace(certificateInfo.IssuerPublicKey) ||
                string.IsNullOrWhiteSpace(certificateInfo.Signature) ||
                !certificateInfo.NotBefore.HasValue ||
                !certificateInfo.NotAfter.HasValue)
            {
                message = "Missing required certificate fields";
                return false;
            }

            message = "Certificate parsed";
            return true;
        }

        private string ExtractLineValue(
            string text,
            string fieldName)
        {
            Match match = Regex.Match(
                text,
                "^" + Regex.Escape(fieldName) + @":\s*(?<value>.*)$",
                RegexOptions.Multiline);

            return match.Success
                ? match.Groups["value"].Value.Trim()
                : "";
        }

        private string ExtractOcspStatus(string ocspResponse)
        {
            string status =
                ExtractLineValue(ocspResponse, "Certificate Status");

            return string.IsNullOrWhiteSpace(status)
                ? ""
                : status.Trim().ToUpperInvariant();
        }

        private bool IsCertificateNotIssued(string text)
        {
            return !string.IsNullOrWhiteSpace(text) &&
                   text.IndexOf(
                       "CERTIFICATE NOT ISSUED",
                       StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private HashAlgorithmName GetHashAlgorithm(string name)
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

        private RSAParameters ParseRsaKey(string key)
        {
            Dictionary<string, string> values = ParseKeyValues(key);

            return new RSAParameters
            {
                Modulus = Decode(values, "Modulus"),
                Exponent = Decode(values, "Exponent")
            };
        }

        private ECParameters ParseEcdsaKey(string key)
        {
            Dictionary<string, string> values = ParseKeyValues(key);

            return new ECParameters
            {
                Curve = GetCurve(values.ContainsKey("Curve")
                    ? values["Curve"]
                    : "P256"),
                Q = new ECPoint
                {
                    X = Decode(values, "QX"),
                    Y = Decode(values, "QY")
                }
            };
        }

        private ECCurve GetCurve(string curveName)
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

        private Dictionary<string, string> ParseKeyValues(string text)
        {
            Dictionary<string, string> values =
                new Dictionary<string, string>(
                    StringComparer.OrdinalIgnoreCase);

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

        private byte[] Decode(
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

        public ISettings Settings => settings;
        public UserControl Presentation => presentation;

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }

        private void OnPropertyChanged(string n)
            => PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(n));

    }
}
