using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIStandardCertificateImport
{
    [PluginInfo(
        "PKI Standard Certificate Import",
        "Import a real X.509 certificate in DER, CER, or PEM format",
        "PKIStandardCertificateImport/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKIStandardCertificateImport : ICrypComponent
    {
        private const string PemBeginMarker = "-----BEGIN CERTIFICATE-----";
        private const string PemEndMarker = "-----END CERTIFICATE-----";

        private readonly PKIStandardCertificateImportSettings settings =
            new PKIStandardCertificateImportSettings();
        private readonly PKIStandardCertificateImportPresentation presentation =
            new PKIStandardCertificateImportPresentation();

        private string standardCertificateDerBase64;
        private string certificateSummary;
        private string importStatus;
        private string subject;
        private string issuer;
        private string serialNumber;
        private string notBefore;
        private string notAfter;
        private string signatureAlgorithm;
        private string publicKeyAlgorithm;

        [PropertyInfo(Direction.OutputData, "X.509 DER Base64", "Imported standard X.509 DER certificate encoded as Base64", false)]
        public string StandardCertificateDerBase64
        {
            get { return standardCertificateDerBase64; }
            private set
            {
                standardCertificateDerBase64 = value;
                OnPropertyChanged("StandardCertificateDerBase64");
            }
        }

        [PropertyInfo(Direction.OutputData, "Certificate Summary", "Summary of the imported X.509 certificate", false)]
        public string CertificateSummary
        {
            get { return certificateSummary; }
            private set
            {
                certificateSummary = value;
                OnPropertyChanged("CertificateSummary");
            }
        }

        [PropertyInfo(Direction.OutputData, "Import Status", "Import result and validation details", false)]
        public string ImportStatus
        {
            get { return importStatus; }
            private set
            {
                importStatus = value;
                OnPropertyChanged("ImportStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "Subject", "X.509 certificate subject", false)]
        public string Subject
        {
            get { return subject; }
            private set
            {
                subject = value;
                OnPropertyChanged("Subject");
            }
        }

        [PropertyInfo(Direction.OutputData, "Issuer", "X.509 certificate issuer", false)]
        public string Issuer
        {
            get { return issuer; }
            private set
            {
                issuer = value;
                OnPropertyChanged("Issuer");
            }
        }

        [PropertyInfo(Direction.OutputData, "Serial Number", "X.509 certificate serial number", false)]
        public string SerialNumber
        {
            get { return serialNumber; }
            private set
            {
                serialNumber = value;
                OnPropertyChanged("SerialNumber");
            }
        }

        [PropertyInfo(Direction.OutputData, "Not Before", "Certificate validity start", false)]
        public string NotBefore
        {
            get { return notBefore; }
            private set
            {
                notBefore = value;
                OnPropertyChanged("NotBefore");
            }
        }

        [PropertyInfo(Direction.OutputData, "Not After", "Certificate validity end", false)]
        public string NotAfter
        {
            get { return notAfter; }
            private set
            {
                notAfter = value;
                OnPropertyChanged("NotAfter");
            }
        }

        [PropertyInfo(Direction.OutputData, "Signature Algorithm", "Certificate signature algorithm", false)]
        public string SignatureAlgorithm
        {
            get { return signatureAlgorithm; }
            private set
            {
                signatureAlgorithm = value;
                OnPropertyChanged("SignatureAlgorithm");
            }
        }

        [PropertyInfo(Direction.OutputData, "Public Key Algorithm", "Certificate public key algorithm", false)]
        public string PublicKeyAlgorithm
        {
            get { return publicKeyAlgorithm; }
            private set
            {
                publicKeyAlgorithm = value;
                OnPropertyChanged("PublicKeyAlgorithm");
            }
        }

        public void Execute()
        {
            ResetOutputs();
            presentation.UpdateStatus("Importing", "-", "-", "-", "-", "-", "-", "-");

            try
            {
                string importPath = ResolveImportPath();
                if (string.IsNullOrWhiteSpace(importPath))
                {
                    Fail("INVALID IMPORT PATH", "ImportPath is empty.");
                    return;
                }

                if (!File.Exists(importPath))
                {
                    Fail("FILE NOT FOUND", "Import file does not exist: " + importPath);
                    return;
                }

                byte[] rawBytes = File.ReadAllBytes(importPath);
                if (rawBytes == null || rawBytes.Length == 0)
                {
                    Fail("EMPTY FILE", "Import file is empty.");
                    return;
                }

                string detectedFormat;
                byte[] derBytes;
                string parseMessage;

                if (!TryExtractDerBytes(
                        rawBytes,
                        Path.GetExtension(importPath),
                        out derBytes,
                        out detectedFormat,
                        out parseMessage))
                {
                    Fail("INVALID X.509 CERTIFICATE", parseMessage);
                    return;
                }

                using (X509Certificate2 certificate =
                    new X509Certificate2(derBytes))
                {
                    byte[] canonicalDer =
                        certificate.Export(X509ContentType.Cert);

                    StandardCertificateDerBase64 =
                        Convert.ToBase64String(canonicalDer);
                    PopulateCertificateOutputs(certificate);
                    CertificateSummary =
                        BuildCertificateSummary(
                            certificate,
                            detectedFormat,
                            importPath);
                    ImportStatus =
                        "Import succeeded" + Environment.NewLine +
                        "Format: " + detectedFormat + Environment.NewLine +
                        "File path: " + importPath + Environment.NewLine +
                        "Parser: " + parseMessage + Environment.NewLine +
                        CertificateSummary;

                    presentation.UpdateStatus(
                        "Success",
                        detectedFormat,
                        Subject,
                        Issuer,
                        SerialNumber,
                        NotBefore + " to " + NotAfter,
                        SignatureAlgorithm,
                        PublicKeyAlgorithm);
                }
            }
            catch (UnauthorizedAccessException ex)
            {
                Fail("ACCESS DENIED", ex.Message);
            }
            catch (IOException ex)
            {
                Fail("FILE I/O ERROR", ex.Message);
            }
            catch (ArgumentException ex)
            {
                Fail("INVALID ARGUMENT", ex.Message);
            }
            catch (CryptographicException ex)
            {
                Fail("INVALID X.509 CERTIFICATE", ex.Message);
            }
            catch (Exception ex)
            {
                Fail("IMPORT FAILED", ex.Message);
            }
        }

        private string ResolveImportPath()
        {
            if (string.IsNullOrWhiteSpace(settings.ImportPath))
            {
                return "";
            }

            return Environment.ExpandEnvironmentVariables(
                settings.ImportPath.Trim());
        }

        private bool TryExtractDerBytes(
            byte[] rawBytes,
            string extension,
            out byte[] derBytes,
            out string detectedFormat,
            out string message)
        {
            derBytes = new byte[0];
            detectedFormat = "Unknown";
            message = "";

            if (settings.ImportFormat ==
                PKIStandardCertificateImportSettings.StandardImportFormat.PEM)
            {
                return TryExtractPemDerBytes(
                    rawBytes,
                    out derBytes,
                    out detectedFormat,
                    out message);
            }

            if (settings.ImportFormat ==
                    PKIStandardCertificateImportSettings.StandardImportFormat.DER ||
                settings.ImportFormat ==
                    PKIStandardCertificateImportSettings.StandardImportFormat.CER)
            {
                return TryValidateDerBytes(
                    rawBytes,
                    GetSelectedBinaryFormatText(),
                    out derBytes,
                    out detectedFormat,
                    out message);
            }

            string text = Encoding.ASCII.GetString(rawBytes);
            if (text.IndexOf(PemBeginMarker, StringComparison.Ordinal) >= 0 ||
                text.IndexOf(PemEndMarker, StringComparison.Ordinal) >= 0)
            {
                return TryExtractPemDerBytes(
                    rawBytes,
                    out derBytes,
                    out detectedFormat,
                    out message);
            }

            string binaryFormat = GetBinaryFormatFromExtension(extension);
            return TryValidateDerBytes(
                rawBytes,
                binaryFormat,
                out derBytes,
                out detectedFormat,
                out message);
        }

        private bool TryExtractPemDerBytes(
            byte[] rawBytes,
            out byte[] derBytes,
            out string detectedFormat,
            out string message)
        {
            derBytes = new byte[0];
            detectedFormat = "PEM Certificate (.pem/.crt)";

            string text = Encoding.ASCII.GetString(rawBytes);
            int beginIndex =
                text.IndexOf(PemBeginMarker, StringComparison.Ordinal);
            int endIndex =
                text.IndexOf(PemEndMarker, StringComparison.Ordinal);

            if (beginIndex < 0 || endIndex < 0 || endIndex <= beginIndex)
            {
                message = "PEM certificate markers are missing or malformed.";
                return false;
            }

            int bodyStart = beginIndex + PemBeginMarker.Length;
            string body = text.Substring(bodyStart, endIndex - bodyStart);
            string compactBody = RemoveWhitespace(body);

            if (string.IsNullOrWhiteSpace(compactBody))
            {
                message = "PEM certificate body is empty.";
                return false;
            }

            try
            {
                derBytes = Convert.FromBase64String(compactBody);
            }
            catch (FormatException ex)
            {
                message = "PEM certificate body is not valid Base64: " + ex.Message;
                return false;
            }

            try
            {
                using (X509Certificate2 ignored =
                    new X509Certificate2(derBytes))
                {
                }
            }
            catch (CryptographicException ex)
            {
                derBytes = new byte[0];
                message = "PEM Base64 does not decode to a valid X.509 certificate: " + ex.Message;
                return false;
            }

            message = "PEM certificate parsed.";
            return true;
        }

        private bool TryValidateDerBytes(
            byte[] rawBytes,
            string formatText,
            out byte[] derBytes,
            out string detectedFormat,
            out string message)
        {
            derBytes = new byte[0];
            detectedFormat = formatText;

            try
            {
                using (X509Certificate2 ignored =
                    new X509Certificate2(rawBytes))
                {
                    derBytes = rawBytes;
                }

                message = "DER encoded X.509 certificate parsed.";
                return true;
            }
            catch (CryptographicException ex)
            {
                message = "Bytes are not a valid DER encoded X.509 certificate: " + ex.Message;
                return false;
            }
        }

        private string RemoveWhitespace(string value)
        {
            StringBuilder builder = new StringBuilder();
            foreach (char character in value)
            {
                if (!char.IsWhiteSpace(character))
                {
                    builder.Append(character);
                }
            }

            return builder.ToString();
        }

        private string GetSelectedBinaryFormatText()
        {
            if (settings.ImportFormat ==
                PKIStandardCertificateImportSettings.StandardImportFormat.CER)
            {
                return "CER Certificate (.cer)";
            }

            return "DER Certificate (.der)";
        }

        private string GetBinaryFormatFromExtension(string extension)
        {
            if (".cer".Equals(extension, StringComparison.OrdinalIgnoreCase))
            {
                return "CER Certificate (.cer)";
            }

            if (".crt".Equals(extension, StringComparison.OrdinalIgnoreCase))
            {
                return "DER/CER Certificate (.crt)";
            }

            return "DER Certificate (.der)";
        }

        private void PopulateCertificateOutputs(X509Certificate2 certificate)
        {
            Subject = Safe(certificate.Subject);
            Issuer = Safe(certificate.Issuer);
            SerialNumber = Safe(certificate.SerialNumber);
            NotBefore = certificate.NotBefore.ToUniversalTime().ToString("u");
            NotAfter = certificate.NotAfter.ToUniversalTime().ToString("u");
            SignatureAlgorithm = Safe(certificate.SignatureAlgorithm.FriendlyName);
            PublicKeyAlgorithm = Safe(certificate.PublicKey.Oid.FriendlyName);
        }

        private string BuildCertificateSummary(
            X509Certificate2 certificate,
            string detectedFormat,
            string importPath)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Format: " + detectedFormat);
            builder.AppendLine("Subject: " + Safe(certificate.Subject));
            builder.AppendLine("Issuer: " + Safe(certificate.Issuer));
            builder.AppendLine("Serial Number: " + Safe(certificate.SerialNumber));
            builder.AppendLine("Not Before: " + certificate.NotBefore.ToUniversalTime().ToString("u"));
            builder.AppendLine("Not After: " + certificate.NotAfter.ToUniversalTime().ToString("u"));
            builder.AppendLine("Signature Algorithm: " + Safe(certificate.SignatureAlgorithm.FriendlyName));
            builder.AppendLine("Public Key Algorithm: " + Safe(certificate.PublicKey.Oid.FriendlyName));
            builder.AppendLine("Thumbprint: " + Safe(certificate.Thumbprint));
            builder.AppendLine("Version: " + certificate.Version);
            builder.AppendLine("Extensions Count: " + certificate.Extensions.Count);

            if (settings.ShowCertificateDetails)
            {
                AppendExtensionDetails(builder, certificate);
                builder.AppendLine("Import Path: " + importPath);
            }

            return builder.ToString().TrimEnd();
        }

        private void AppendExtensionDetails(
            StringBuilder builder,
            X509Certificate2 certificate)
        {
            foreach (X509Extension extension in certificate.Extensions)
            {
                X509BasicConstraintsExtension basicConstraints =
                    extension as X509BasicConstraintsExtension;
                if (basicConstraints != null)
                {
                    builder.AppendLine(
                        "Basic Constraints: CA=" +
                        basicConstraints.CertificateAuthority +
                        ", Critical=" +
                        basicConstraints.Critical);
                    continue;
                }

                X509KeyUsageExtension keyUsage =
                    extension as X509KeyUsageExtension;
                if (keyUsage != null)
                {
                    builder.AppendLine(
                        "Key Usage: " +
                        keyUsage.KeyUsages +
                        ", Critical=" +
                        keyUsage.Critical);
                    continue;
                }

                X509SubjectKeyIdentifierExtension subjectKeyIdentifier =
                    extension as X509SubjectKeyIdentifierExtension;
                if (subjectKeyIdentifier != null)
                {
                    builder.AppendLine(
                        "Subject Key Identifier: " +
                        Safe(subjectKeyIdentifier.SubjectKeyIdentifier));
                }
            }
        }

        private void ResetOutputs()
        {
            StandardCertificateDerBase64 = "";
            CertificateSummary = "";
            ImportStatus = "";
            Subject = "";
            Issuer = "";
            SerialNumber = "";
            NotBefore = "";
            NotAfter = "";
            SignatureAlgorithm = "";
            PublicKeyAlgorithm = "";
        }

        private void Fail(string status, string message)
        {
            StandardCertificateDerBase64 = "";
            CertificateSummary = "";
            ImportStatus = status + Environment.NewLine + message;
            presentation.UpdateStatus(
                status,
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-");
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? "-"
                : value.Trim();
        }

        public ISettings Settings { get { return settings; } }
        public UserControl Presentation { get { return presentation; } }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }

        private void OnPropertyChanged(string name)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
        }
    }
}
