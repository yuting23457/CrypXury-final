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
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;

namespace CrypTool.Plugins.PKIShared
{
    /// <summary>
    /// 解析 CrypXury 教學用 X.509-like 憑證文字。
    /// 此 parser 不改變 CrypTool Port 型別；外部仍可用 string 傳遞憑證。
    /// </summary>
    public static class CrypXuryCertificateParser
    {
        /// <summary>
        /// 嘗試解析 PKICertificate 目前實際輸出的憑證文字格式。
        /// 解析成功時回傳 true；必要欄位缺失或憑證代表失敗狀態時回傳 false。
        /// </summary>
        /// <param name="certificateText">完整憑證文字。</param>
        /// <param name="certificateInfo">解析後的憑證資料。</param>
        /// <param name="message">解析結果或缺失欄位說明。</param>
        /// <returns>必要欄位存在且格式可辨識時回傳 true。</returns>
        public static bool TryParse(
            string certificateText,
            out CertificateInfo certificateInfo,
            out string message)
        {
            certificateInfo = new CertificateInfo();

            if (string.IsNullOrWhiteSpace(certificateText))
            {
                message = "Certificate text is empty.";
                return false;
            }

            certificateInfo.RawText = certificateText;

            if (IsCertificateFailureText(certificateText, out message))
            {
                return false;
            }

            certificateInfo.SignedData =
                ExtractSection(
                    certificateText,
                    "-----BEGIN CRYPXURY CERTIFICATE SIGNED DATA-----",
                    "-----END CRYPXURY CERTIFICATE SIGNED DATA-----");

            certificateInfo.Signature =
                ExtractSection(
                    certificateText,
                    "Signature:",
                    "===== END CERTIFICATE =====");

            certificateInfo.Fingerprint =
                ExtractFingerprint(certificateText);

            List<string> notes = new List<string>();

            if (string.IsNullOrWhiteSpace(certificateInfo.SignedData))
            {
                message = "Missing certificate signed data section.";
                return false;
            }

            certificateInfo.Version =
                ExtractLineValue(certificateInfo.SignedData, "Version");
            certificateInfo.SerialNumber =
                ExtractLineValue(certificateInfo.SignedData, "Serial Number");
            certificateInfo.LifecycleStatus =
                ExtractLineValue(certificateInfo.SignedData, "Lifecycle Status");
            certificateInfo.Issuer =
                ExtractLineValue(certificateInfo.SignedData, "Issuer");
            certificateInfo.Subject =
                ExtractSection(certificateInfo.SignedData, "Subject:", "Validity:");

            string notBeforeText =
                ExtractLineValue(certificateInfo.SignedData, "Not Before UTC");
            string notAfterText =
                ExtractLineValue(certificateInfo.SignedData, "Not After UTC");

            DateTime dateValue;
            if (TryParseDate(notBeforeText, out dateValue))
            {
                certificateInfo.NotBefore = dateValue;
            }
            else if (!string.IsNullOrWhiteSpace(notBeforeText))
            {
                notes.Add("Not Before UTC could not be parsed.");
            }

            if (TryParseDate(notAfterText, out dateValue))
            {
                certificateInfo.NotAfter = dateValue;
            }
            else if (!string.IsNullOrWhiteSpace(notAfterText))
            {
                notes.Add("Not After UTC could not be parsed.");
            }

            certificateInfo.SignatureAlgorithm =
                ExtractLineValue(certificateInfo.SignedData, "Signature Algorithm");
            certificateInfo.HashAlgorithm =
                ExtractLineValue(certificateInfo.SignedData, "Hash Algorithm");
            certificateInfo.PublicKeyAlgorithm =
                ExtractLineValue(certificateInfo.SignedData, "Public Key Algorithm");
            certificateInfo.KeyUsage =
                ExtractLineValue(certificateInfo.SignedData, "Key Usage");

            string basicConstraints =
                ExtractLineValue(certificateInfo.SignedData, "Basic Constraints");
            if (!string.IsNullOrWhiteSpace(basicConstraints))
            {
                certificateInfo.BasicConstraintsCa =
                    basicConstraints.IndexOf(
                        "CA=True",
                        StringComparison.OrdinalIgnoreCase) >= 0;
            }

            certificateInfo.SubjectPublicKey =
                ExtractSection(
                    certificateInfo.SignedData,
                    "Subject Public Key:",
                    "Issuer Public Key:");
            certificateInfo.IssuerPublicKey =
                ExtractFromMarkerToEnd(
                    certificateInfo.SignedData,
                    "Issuer Public Key:");

            AddMissingOptionalNotes(certificateInfo, notes);

            List<string> missingRequired = new List<string>();
            if (string.IsNullOrWhiteSpace(certificateInfo.SerialNumber))
            {
                missingRequired.Add("Serial Number");
            }

            if (string.IsNullOrWhiteSpace(certificateInfo.Issuer))
            {
                missingRequired.Add("Issuer");
            }

            if (string.IsNullOrWhiteSpace(certificateInfo.Subject))
            {
                missingRequired.Add("Subject");
            }

            if (missingRequired.Count > 0)
            {
                message =
                    "Missing required certificate fields: " +
                    string.Join(", ", missingRequired.ToArray()) +
                    BuildNotesText(notes);
                return false;
            }

            message = notes.Count == 0
                ? "Certificate parsed successfully."
                : "Certificate parsed with notes: " +
                  string.Join("; ", notes.ToArray());
            return true;
        }

        /// <summary>
        /// 從單行欄位擷取冒號後方的值。
        /// </summary>
        private static string ExtractLineValue(
            string text,
            string fieldName)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                return "";
            }

            Match match = Regex.Match(
                text,
                "^" + Regex.Escape(fieldName) + @":\s*(?<value>.*)$",
                RegexOptions.Multiline);

            return match.Success
                ? match.Groups["value"].Value.Trim()
                : "";
        }

        /// <summary>
        /// 擷取兩個文字標記之間的區塊。
        /// </summary>
        private static string ExtractSection(
            string text,
            string startMarker,
            string endMarker)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                return "";
            }

            int startIndex =
                text.IndexOf(startMarker, StringComparison.Ordinal);
            if (startIndex < 0)
            {
                return "";
            }

            startIndex += startMarker.Length;

            int endIndex =
                text.IndexOf(endMarker, startIndex, StringComparison.Ordinal);
            if (endIndex < 0)
            {
                return "";
            }

            return text.Substring(startIndex, endIndex - startIndex).Trim();
        }

        /// <summary>
        /// 嘗試解析 PKICertificate 使用 "o" 格式輸出的 UTC 時間。
        /// </summary>
        private static bool TryParseDate(
            string text,
            out DateTime value)
        {
            value = DateTime.MinValue;

            if (string.IsNullOrWhiteSpace(text))
            {
                return false;
            }

            DateTime parsed;
            if (!DateTime.TryParse(
                    text,
                    null,
                    DateTimeStyles.RoundtripKind,
                    out parsed))
            {
                return false;
            }

            value = parsed.ToUniversalTime();
            return true;
        }

        /// <summary>
        /// 判斷憑證文字是否代表未簽發或錯誤狀態。
        /// </summary>
        private static bool IsCertificateFailureText(
            string certificateText,
            out string message)
        {
            if (certificateText.IndexOf(
                    "CERTIFICATE NOT ISSUED",
                    StringComparison.OrdinalIgnoreCase) >= 0)
            {
                message = "Certificate was not issued.";
                return true;
            }

            if (certificateText.IndexOf(
                    "CERTIFICATE ERROR",
                    StringComparison.OrdinalIgnoreCase) >= 0)
            {
                message = "Certificate text contains a certificate error.";
                return true;
            }

            if (certificateText.IndexOf(
                    "CSR ERROR",
                    StringComparison.OrdinalIgnoreCase) >= 0)
            {
                message = "Certificate text contains a CSR error.";
                return true;
            }

            message = "";
            return false;
        }

        /// <summary>
        /// 從某個標記擷取到文字結尾。
        /// </summary>
        private static string ExtractFromMarkerToEnd(
            string text,
            string marker)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                return "";
            }

            int index = text.IndexOf(marker, StringComparison.Ordinal);
            if (index < 0)
            {
                return "";
            }

            return text.Substring(index + marker.Length).Trim();
        }

        /// <summary>
        /// 擷取憑證結尾的 fingerprint 區塊。
        /// </summary>
        private static string ExtractFingerprint(string certificateText)
        {
            Match match = Regex.Match(
                certificateText,
                @"Fingerprint\s*\([^)]*\):\s*(?<value>[A-Fa-f0-9:]+)",
                RegexOptions.Multiline);

            return match.Success
                ? match.Groups["value"].Value.Trim()
                : "";
        }

        /// <summary>
        /// 將非必要欄位缺失情形加入解析備註。
        /// </summary>
        private static void AddMissingOptionalNotes(
            CertificateInfo certificateInfo,
            List<string> notes)
        {
            AddMissingOptionalNote(certificateInfo.Version, "Version", notes);
            AddMissingOptionalNote(certificateInfo.LifecycleStatus, "Lifecycle Status", notes);
            AddMissingOptionalNote(certificateInfo.SignatureAlgorithm, "Signature Algorithm", notes);
            AddMissingOptionalNote(certificateInfo.HashAlgorithm, "Hash Algorithm", notes);
            AddMissingOptionalNote(certificateInfo.PublicKeyAlgorithm, "Public Key Algorithm", notes);
            AddMissingOptionalNote(certificateInfo.KeyUsage, "Key Usage", notes);
            AddMissingOptionalNote(certificateInfo.SubjectPublicKey, "Subject Public Key", notes);
            AddMissingOptionalNote(certificateInfo.IssuerPublicKey, "Issuer Public Key", notes);
            AddMissingOptionalNote(certificateInfo.Signature, "Signature", notes);
            AddMissingOptionalNote(certificateInfo.Fingerprint, "Fingerprint", notes);

            if (!certificateInfo.NotBefore.HasValue)
            {
                notes.Add("Missing optional field: Not Before UTC.");
            }

            if (!certificateInfo.NotAfter.HasValue)
            {
                notes.Add("Missing optional field: Not After UTC.");
            }

            if (!certificateInfo.BasicConstraintsCa.HasValue)
            {
                notes.Add("Missing optional field: Basic Constraints.");
            }
        }

        /// <summary>
        /// 若文字欄位缺失，加入非必要欄位備註。
        /// </summary>
        private static void AddMissingOptionalNote(
            string value,
            string fieldName,
            List<string> notes)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                notes.Add("Missing optional field: " + fieldName + ".");
            }
        }

        /// <summary>
        /// 將備註附加到錯誤訊息後方。
        /// </summary>
        private static string BuildNotesText(List<string> notes)
        {
            return notes.Count == 0
                ? "."
                : ". Notes: " + string.Join("; ", notes.ToArray());
        }
    }
}
