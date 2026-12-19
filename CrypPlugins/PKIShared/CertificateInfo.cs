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

namespace CrypTool.Plugins.PKIShared
{
    /// <summary>
    /// 表示 CrypXury 教學用 X.509-like 憑證的解析結果。
    /// 此類別只保存資料，不實作 CrypTool 外掛介面，也不作為 Port 型別使用。
    /// </summary>
    public class CertificateInfo
    {
        /// <summary>
        /// 憑證格式版本；目前 PKICertificate 尚未輸出此欄位，因此可能為空字串。
        /// </summary>
        public string Version { get; set; }

        /// <summary>
        /// 憑證序號，對應文字欄位 "Serial Number:"。
        /// </summary>
        public string SerialNumber { get; set; }

        /// <summary>
        /// 憑證生命週期狀態，對應文字欄位 "Lifecycle Status:"。
        /// </summary>
        public string LifecycleStatus { get; set; }

        /// <summary>
        /// 簽發者名稱，對應文字欄位 "Issuer:"。
        /// </summary>
        public string Issuer { get; set; }

        /// <summary>
        /// 主體資料區塊，對應 "Subject:" 到 "Validity:" 之間的內容。
        /// </summary>
        public string Subject { get; set; }

        /// <summary>
        /// 憑證有效期開始時間，對應文字欄位 "Not Before UTC:"。
        /// </summary>
        public DateTime? NotBefore { get; set; }

        /// <summary>
        /// 憑證有效期結束時間，對應文字欄位 "Not After UTC:"。
        /// </summary>
        public DateTime? NotAfter { get; set; }

        /// <summary>
        /// CA 簽章演算法，對應文字欄位 "Signature Algorithm:"。
        /// </summary>
        public string SignatureAlgorithm { get; set; }

        /// <summary>
        /// 雜湊演算法，對應文字欄位 "Hash Algorithm:"。
        /// </summary>
        public string HashAlgorithm { get; set; }

        /// <summary>
        /// 申請者公開金鑰演算法，對應文字欄位 "Public Key Algorithm:"。
        /// </summary>
        public string PublicKeyAlgorithm { get; set; }

        /// <summary>
        /// 憑證用途，對應文字欄位 "Key Usage:"。
        /// </summary>
        public string KeyUsage { get; set; }

        /// <summary>
        /// Basic Constraints 的 CA 旗標，對應文字欄位 "Basic Constraints: CA=True/False"。
        /// </summary>
        public bool? BasicConstraintsCa { get; set; }

        /// <summary>
        /// 主體公開金鑰區塊，對應 "Subject Public Key:" 到 "Issuer Public Key:" 之間的內容。
        /// </summary>
        public string SubjectPublicKey { get; set; }

        /// <summary>
        /// 簽發者公開金鑰區塊，對應 "Issuer Public Key:" 到 signed data 結尾之間的內容。
        /// </summary>
        public string IssuerPublicKey { get; set; }

        /// <summary>
        /// 憑證簽章，對應 "Signature:" 到 "===== END CERTIFICATE =====" 之間的 Base64 內容。
        /// </summary>
        public string Signature { get; set; }

        /// <summary>
        /// 憑證指紋，對應 "Fingerprint (...):" 後方的十六進位字串。
        /// </summary>
        public string Fingerprint { get; set; }

        /// <summary>
        /// 被 CA 簽章保護的原始資料區塊。
        /// </summary>
        public string SignedData { get; set; }

        /// <summary>
        /// 未修改的完整憑證文字。
        /// </summary>
        public string RawText { get; set; }
    }
}
