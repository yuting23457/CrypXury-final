using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIStandardCRLImport
{
    [PluginInfo(
        "PKI Standard CRL Import",
        "Import a real standard X.509 CRL in DER or PEM format",
        "PKIStandardCRLImport/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKIStandardCRLImport : ICrypComponent
    {
        private const string PemBeginMarker = "-----BEGIN X509 CRL-----";
        private const string PemEndMarker = "-----END X509 CRL-----";
        private const string AlternatePemBeginMarker = "-----BEGIN CRL-----";
        private const string AlternatePemEndMarker = "-----END CRL-----";
        private const long MaxFileSizeBytes = 25L * 1024L * 1024L;
        private const int MaxPresentationEntries = 20;

        private readonly PKIStandardCRLImportSettings settings =
            new PKIStandardCRLImportSettings();
        private readonly PKIStandardCRLImportPresentation presentation =
            new PKIStandardCRLImportPresentation();

        private string standardCrlDerBase64;
        private string crlSummary;
        private string importStatus;
        private string issuer;
        private string thisUpdate;
        private string nextUpdate;
        private string crlNumber;
        private string revokedCertificateCount;
        private string revokedSerialList;

        [PropertyInfo(Direction.OutputData, "Standard CRL DER Base64", "Imported standard X.509 CRL DER encoded as Base64", false)]
        public string StandardCRLDerBase64
        {
            get { return standardCrlDerBase64; }
            private set
            {
                standardCrlDerBase64 = value;
                OnPropertyChanged("StandardCRLDerBase64");
            }
        }

        [PropertyInfo(Direction.OutputData, "CRL Summary", "Summary of the imported X.509 CRL", false)]
        public string CRLSummary
        {
            get { return crlSummary; }
            private set
            {
                crlSummary = value;
                OnPropertyChanged("CRLSummary");
            }
        }

        [PropertyInfo(Direction.OutputData, "Import Status", "Import result and parsing details", false)]
        public string ImportStatus
        {
            get { return importStatus; }
            private set
            {
                importStatus = value;
                OnPropertyChanged("ImportStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "Issuer", "X.509 CRL issuer", false)]
        public string Issuer
        {
            get { return issuer; }
            private set
            {
                issuer = value;
                OnPropertyChanged("Issuer");
            }
        }

        [PropertyInfo(Direction.OutputData, "This Update", "CRL thisUpdate time", false)]
        public string ThisUpdate
        {
            get { return thisUpdate; }
            private set
            {
                thisUpdate = value;
                OnPropertyChanged("ThisUpdate");
            }
        }

        [PropertyInfo(Direction.OutputData, "Next Update", "CRL nextUpdate time", false)]
        public string NextUpdate
        {
            get { return nextUpdate; }
            private set
            {
                nextUpdate = value;
                OnPropertyChanged("NextUpdate");
            }
        }

        [PropertyInfo(Direction.OutputData, "CRL Number", "CRL Number extension value", false)]
        public string CRLNumber
        {
            get { return crlNumber; }
            private set
            {
                crlNumber = value;
                OnPropertyChanged("CRLNumber");
            }
        }

        [PropertyInfo(Direction.OutputData, "Revoked Certificate Count", "Number of revoked certificates in the CRL", false)]
        public string RevokedCertificateCount
        {
            get { return revokedCertificateCount; }
            private set
            {
                revokedCertificateCount = value;
                OnPropertyChanged("RevokedCertificateCount");
            }
        }

        [PropertyInfo(Direction.OutputData, "Revoked Serial List", "All revoked serial numbers and entry metadata", false)]
        public string RevokedSerialList
        {
            get { return revokedSerialList; }
            private set
            {
                revokedSerialList = value;
                OnPropertyChanged("RevokedSerialList");
            }
        }

        public void Execute()
        {
            ResetOutputs();
            presentation.UpdateStatus(
                "Importing",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-");

            try
            {
                string importPath = ResolveImportPath();
                if (string.IsNullOrWhiteSpace(importPath))
                {
                    Fail("INVALID IMPORT PATH", "ImportPath is empty.");
                    return;
                }

                if (IsCrypXuryCrlPath(importPath))
                {
                    UnsupportedCrypXuryCrl();
                    return;
                }

                if (!File.Exists(importPath))
                {
                    Fail("FILE NOT FOUND", "Import file does not exist: " + importPath);
                    return;
                }

                FileInfo fileInfo = new FileInfo(importPath);
                if (fileInfo.Length == 0)
                {
                    Fail("EMPTY FILE", "Import file is empty.");
                    return;
                }

                if (fileInfo.Length > MaxFileSizeBytes)
                {
                    Fail(
                        "FILE TOO LARGE",
                        "CRL file exceeds the configured safety limit of " +
                        MaxFileSizeBytes + " bytes.");
                    return;
                }

                byte[] rawBytes = File.ReadAllBytes(importPath);
                if (LooksLikeCrypXuryCrl(rawBytes))
                {
                    UnsupportedCrypXuryCrl();
                    return;
                }

                byte[] derBytes;
                string detectedFormat;
                string parseMessage;
                if (!TryExtractDerBytes(
                        rawBytes,
                        Path.GetExtension(importPath),
                        out derBytes,
                        out detectedFormat,
                        out parseMessage))
                {
                    Fail("INVALID X.509 CRL", parseMessage);
                    return;
                }

                X509Crl crl;
                string crlParseMessage;
                if (!TryParseCrl(derBytes, out crl, out crlParseMessage))
                {
                    Fail("INVALID X.509 CRL", crlParseMessage);
                    return;
                }

                byte[] canonicalDer = crl.GetEncoded();
                StandardCRLDerBase64 = Convert.ToBase64String(canonicalDer);

                List<RevokedEntryInfo> entries =
                    ExtractRevokedEntries(crl);
                PopulateCrlOutputs(crl, entries);

                CRLSummary =
                    BuildCrlSummary(
                        crl,
                        entries,
                        detectedFormat,
                        importPath,
                        parseMessage,
                        crlParseMessage);
                ImportStatus =
                    "Import succeeded" + Environment.NewLine +
                    "Format: " + detectedFormat + Environment.NewLine +
                    "File path: " + importPath + Environment.NewLine +
                    "Parser: " + parseMessage + Environment.NewLine +
                    "CRL parser: " + crlParseMessage;

                presentation.UpdateStatus(
                    "Success",
                    detectedFormat,
                    Issuer,
                    ThisUpdate,
                    NextUpdate,
                    CRLNumber,
                    Safe(crl.SigAlgName),
                    RevokedCertificateCount,
                    BuildPresentationEntries(entries));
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
                PKIStandardCRLImportSettings.StandardCrlImportFormat.PemCrl)
            {
                return TryExtractPemDerBytes(
                    rawBytes,
                    out derBytes,
                    out detectedFormat,
                    out message);
            }

            if (settings.ImportFormat ==
                PKIStandardCRLImportSettings.StandardCrlImportFormat.DerCrl)
            {
                derBytes = rawBytes;
                detectedFormat = "DER CRL (.crl/.der)";
                message = "DER CRL bytes selected.";
                return true;
            }

            string text = Encoding.ASCII.GetString(rawBytes);
            if (text.IndexOf(PemBeginMarker, StringComparison.Ordinal) >= 0 ||
                text.IndexOf(AlternatePemBeginMarker, StringComparison.Ordinal) >= 0)
            {
                return TryExtractPemDerBytes(
                    rawBytes,
                    out derBytes,
                    out detectedFormat,
                    out message);
            }

            derBytes = rawBytes;
            detectedFormat = GetBinaryFormatFromExtension(extension);
            message = "DER CRL bytes selected by content auto-detection.";
            return true;
        }

        private bool TryExtractPemDerBytes(
            byte[] rawBytes,
            out byte[] derBytes,
            out string detectedFormat,
            out string message)
        {
            derBytes = new byte[0];
            detectedFormat = "PEM CRL (.pem/.crl)";

            string text = Encoding.ASCII.GetString(rawBytes);
            int beginIndex =
                text.IndexOf(PemBeginMarker, StringComparison.Ordinal);
            int endIndex =
                text.IndexOf(PemEndMarker, StringComparison.Ordinal);
            string beginMarker = PemBeginMarker;

            if (beginIndex < 0 || endIndex < 0 || endIndex <= beginIndex)
            {
                beginIndex =
                    text.IndexOf(AlternatePemBeginMarker, StringComparison.Ordinal);
                endIndex =
                    text.IndexOf(AlternatePemEndMarker, StringComparison.Ordinal);
                beginMarker = AlternatePemBeginMarker;
            }

            if (beginIndex < 0 || endIndex < 0 || endIndex <= beginIndex)
            {
                message = "PEM CRL markers are missing or malformed.";
                return false;
            }

            int bodyStart = beginIndex + beginMarker.Length;
            string body = text.Substring(bodyStart, endIndex - bodyStart);
            string compactBody = RemoveWhitespace(body);

            if (string.IsNullOrWhiteSpace(compactBody))
            {
                message = "PEM CRL body is empty.";
                return false;
            }

            try
            {
                derBytes = Convert.FromBase64String(compactBody);
            }
            catch (FormatException ex)
            {
                message = "PEM CRL body is not valid Base64: " + ex.Message;
                return false;
            }

            message = "PEM CRL parsed.";
            return true;
        }

        private bool TryParseCrl(
            byte[] derBytes,
            out X509Crl crl,
            out string message)
        {
            crl = null;
            message = "";

            try
            {
                X509CrlParser parser = new X509CrlParser();
                crl = parser.ReadCrl(derBytes);
                if (crl == null)
                {
                    message = "BouncyCastle did not return a CRL object.";
                    return false;
                }

                message = "Standard X.509 CRL parsed.";
                return true;
            }
            catch (Exception ex)
            {
                message = "Bytes are not a valid standard X.509 CRL: " + ex.Message;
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

        private string GetBinaryFormatFromExtension(string extension)
        {
            if (".crl".Equals(extension, StringComparison.OrdinalIgnoreCase))
            {
                return "DER CRL (.crl)";
            }

            if (".der".Equals(extension, StringComparison.OrdinalIgnoreCase))
            {
                return "DER CRL (.der)";
            }

            return "DER CRL";
        }

        private bool IsCrypXuryCrlPath(string importPath)
        {
            return ".cxcrl".Equals(
                Path.GetExtension(importPath),
                StringComparison.OrdinalIgnoreCase);
        }

        private bool LooksLikeCrypXuryCrl(byte[] rawBytes)
        {
            string text = Encoding.ASCII.GetString(rawBytes);
            return
                text.IndexOf("-----BEGIN CRYPXURY CRL FILE-----", StringComparison.Ordinal) >= 0 ||
                text.IndexOf("===== CRYPXURY CERTIFICATE REVOCATION LIST =====", StringComparison.Ordinal) >= 0;
        }

        private void UnsupportedCrypXuryCrl()
        {
            Fail(
                "UNSUPPORTED FORMAT",
                "CrypXury .cxcrl is a teaching CRL format and is not a standard X.509 CRL.");
        }

        private List<RevokedEntryInfo> ExtractRevokedEntries(X509Crl crl)
        {
            List<RevokedEntryInfo> entries = new List<RevokedEntryInfo>();
            ISet<X509CrlEntry> revokedCertificates =
                crl.GetRevokedCertificates();

            if (revokedCertificates == null)
            {
                return entries;
            }

            foreach (X509CrlEntry entry in revokedCertificates)
            {
                entries.Add(new RevokedEntryInfo
                {
                    SerialNumber = ToHexSerial(entry.SerialNumber),
                    RevocationDate = entry.RevocationDate.ToUniversalTime().ToString("u"),
                    Reason = GetReasonCodeText(entry)
                });
            }

            return entries;
        }

        private void PopulateCrlOutputs(
            X509Crl crl,
            List<RevokedEntryInfo> entries)
        {
            Issuer = Safe(crl.IssuerDN == null ? "" : crl.IssuerDN.ToString());
            ThisUpdate = crl.ThisUpdate.ToUniversalTime().ToString("u");
            NextUpdate = crl.NextUpdate.HasValue
                ? crl.NextUpdate.Value.ToUniversalTime().ToString("u")
                : "Not Present";
            CRLNumber = GetCrlNumber(crl);
            RevokedCertificateCount = entries.Count.ToString();
            RevokedSerialList = BuildRevokedSerialList(entries);
        }

        private string BuildCrlSummary(
            X509Crl crl,
            List<RevokedEntryInfo> entries,
            string detectedFormat,
            string importPath,
            string parseMessage,
            string crlParseMessage)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("Standard X.509 CRL");
            builder.AppendLine();
            builder.AppendLine("Format: " + detectedFormat);
            builder.AppendLine("Issuer:");
            builder.AppendLine(Issuer);
            builder.AppendLine("This Update:");
            builder.AppendLine(ThisUpdate);
            builder.AppendLine("Next Update:");
            builder.AppendLine(NextUpdate);
            builder.AppendLine("CRL Number:");
            builder.AppendLine(CRLNumber);
            builder.AppendLine("Signature Algorithm:");
            builder.AppendLine(Safe(crl.SigAlgName));
            builder.AppendLine("Revoked Certificates:");
            builder.AppendLine(entries.Count.ToString());
            builder.AppendLine("Parser:");
            builder.AppendLine(parseMessage);
            builder.AppendLine(crlParseMessage);

            if (settings.ShowRevokedEntries)
            {
                AppendRevokedEntries(builder, entries);
            }

            builder.AppendLine("Import Path: " + importPath);
            builder.AppendLine("Signature Verification: Not performed in Import stage. Provide the issuer CA certificate to a future Standard CRL Verify component.");
            return builder.ToString().TrimEnd();
        }

        private void AppendRevokedEntries(
            StringBuilder builder,
            List<RevokedEntryInfo> entries)
        {
            builder.AppendLine();
            builder.AppendLine("Revoked Entries:");
            if (entries.Count == 0)
            {
                builder.AppendLine("None");
                return;
            }

            for (int i = 0; i < entries.Count; i++)
            {
                RevokedEntryInfo entry = entries[i];
                builder.AppendLine("[" + (i + 1) + "]");
                builder.AppendLine("Serial Number: " + entry.SerialNumber);
                builder.AppendLine("Revocation Date: " + entry.RevocationDate);
                builder.AppendLine("Reason: " + entry.Reason);
            }
        }

        private string BuildPresentationEntries(List<RevokedEntryInfo> entries)
        {
            if (!settings.ShowRevokedEntries)
            {
                return "Revoked entry display disabled.";
            }

            if (entries.Count == 0)
            {
                return "No revoked certificates.";
            }

            StringBuilder builder = new StringBuilder();
            int visibleCount = Math.Min(entries.Count, MaxPresentationEntries);
            for (int i = 0; i < visibleCount; i++)
            {
                RevokedEntryInfo entry = entries[i];
                builder.AppendLine("[" + (i + 1) + "] " + entry.SerialNumber);
                builder.AppendLine("Date: " + entry.RevocationDate);
                builder.AppendLine("Reason: " + entry.Reason);
            }

            if (entries.Count > MaxPresentationEntries)
            {
                builder.AppendLine(
                    "Showing " + MaxPresentationEntries +
                    " of " + entries.Count + " revoked certificates.");
            }

            return builder.ToString().TrimEnd();
        }

        private string BuildRevokedSerialList(List<RevokedEntryInfo> entries)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("===== STANDARD X.509 CRL REVOKED SERIAL LIST =====");
            builder.AppendLine("Total Revoked Certificates: " + entries.Count);
            for (int i = 0; i < entries.Count; i++)
            {
                RevokedEntryInfo entry = entries[i];
                builder.AppendLine();
                builder.AppendLine("[" + (i + 1) + "]");
                builder.AppendLine("Serial Number: " + entry.SerialNumber);
                builder.AppendLine("Revocation Date: " + entry.RevocationDate);
                builder.AppendLine("Reason: " + entry.Reason);
            }

            builder.AppendLine("===== END STANDARD X.509 CRL REVOKED SERIAL LIST =====");
            return builder.ToString().TrimEnd();
        }

        private string GetCrlNumber(X509Crl crl)
        {
            try
            {
                X509Extension extension =
                    crl.GetExtension(X509Extensions.CrlNumber);
                if (extension == null)
                {
                    return "Not Present";
                }

                Asn1Object parsedValue = extension.GetParsedValue();
                DerInteger integer = parsedValue as DerInteger;
                if (integer == null)
                {
                    return "Present, unable to parse";
                }

                return integer.PositiveValue.ToString();
            }
            catch (Exception)
            {
                return "Present, unable to parse";
            }
        }

        private string GetReasonCodeText(X509CrlEntry entry)
        {
            try
            {
                X509Extension extension =
                    entry.GetExtension(X509Extensions.ReasonCode);
                if (extension == null)
                {
                    return "Not Present";
                }

                Asn1Object parsedValue = extension.GetParsedValue();
                CrlReason reason = parsedValue as CrlReason;
                if (reason != null)
                {
                    return MapReasonCode(reason.IntValueExact);
                }

                DerEnumerated enumerated = parsedValue as DerEnumerated;
                if (enumerated != null)
                {
                    return MapReasonCode(enumerated.IntValueExact);
                }

                return "Present, unable to parse";
            }
            catch (Exception)
            {
                return "Present, unable to parse";
            }
        }

        private string MapReasonCode(int reason)
        {
            switch (reason)
            {
                case 0:
                    return "Unspecified";
                case 1:
                    return "Key Compromise";
                case 2:
                    return "CA Compromise";
                case 3:
                    return "Affiliation Changed";
                case 4:
                    return "Superseded";
                case 5:
                    return "Cessation Of Operation";
                case 6:
                    return "Certificate Hold";
                case 8:
                    return "Remove From CRL";
                case 9:
                    return "Privilege Withdrawn";
                case 10:
                    return "AA Compromise";
                default:
                    return "Unknown Reason Code (" + reason + ")";
            }
        }

        private string ToHexSerial(Org.BouncyCastle.Math.BigInteger serial)
        {
            if (serial == null)
            {
                return "-";
            }

            return serial.ToString(16).ToUpperInvariant();
        }

        private void Fail(string status, string message)
        {
            StandardCRLDerBase64 = "";
            CRLSummary = message;
            ImportStatus = status + Environment.NewLine + message;
            presentation.UpdateStatus(
                status,
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
                message);
        }

        private void ResetOutputs()
        {
            StandardCRLDerBase64 = "";
            CRLSummary = "";
            ImportStatus = "";
            Issuer = "";
            ThisUpdate = "";
            NextUpdate = "";
            CRLNumber = "";
            RevokedCertificateCount = "";
            RevokedSerialList = "";
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value.Trim();
        }

        private class RevokedEntryInfo
        {
            public string SerialNumber { get; set; }
            public string RevocationDate { get; set; }
            public string Reason { get; set; }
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
