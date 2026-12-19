using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;
using System.Windows.Controls;
using System;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Crypto.Digests;

namespace CrypTool.Plugins.ECDSA
{
    [PluginBase.Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ECDSA", "ECDSA Plugin for Signing and Verifying", "ECDSA/userdoc.xml", new[] { "ECDSA/ecdsa.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class ECDSA : ICrypComponent
    {
        private readonly ECDSASettings _settings = new ECDSASettings();
        private bool verifysucess;

        [PropertyInfo(Direction.InputData, "Message", "Message to be signed or verified.")]
        public byte[] Message { get; set; }

        [PropertyInfo(Direction.InputData, "Curve Parameters p, a, b", "The curve parameters p, a, and b combined into one string.")]
        public string CurvePAB { get; set; }

        [PropertyInfo(Direction.InputData, "Generator G", "Generator point G as a combined coordinate string.")]
        public string GeneratorG { get; set; }

        [PropertyInfo(Direction.InputData, "Order n", "Curve order n.")]
        public BigInteger OrderN { get; set; }

        [PropertyInfo(Direction.InputData, "Private Key D", "Private key for signing (in BigInteger format).")]
        public string PrivateKeyD { get; set; }

        [PropertyInfo(Direction.InputData, "Public Key Q", "Public key for verification (in string format).")]
        public string PublicKeyQ { get; set; }

        [PropertyInfo(Direction.InputData, "Signature", "Signature to be verified.")]
        public byte[] Signature { get; set; }

        [PropertyInfo(Direction.OutputData, "Generated Signature", "Generated signature after signing.")]
        public byte[] GeneratedSignature { get; set; }

        [PropertyInfo(Direction.OutputData, "Verification Validity", "Indicates whether the verification was valid.", true)]
        public bool Verifysuccess { get; set; }

        [PropertyInfo(Direction.OutputData, "Verification Result", "Result of the verification.")]
        public string VerificationResult { get; set; }

        public ISettings Settings => _settings;

        public UserControl Presentation => null;

        public void PreExecution() { }

        public void Execute()
        {
            ProgressChanged(0, 1);

            if (Message == null || Message.Length == 0)
            {
                GuiLogMessage("Message is null or empty. Please provide a valid message.", NotificationLevel.Error);
                return;
            }

            if (_settings.Action == 0) // Sign
            {
                if (PrivateKeyD == null || PrivateKeyD.Length == 0)
                {
                    GuiLogMessage("Private Key is null or empty. Please provide a valid private Key.", NotificationLevel.Error);
                    return;
                }
                GeneratedSignature = SignMessage(Message, PrivateKeyD);
                OnPropertyChanged(nameof(GeneratedSignature));
            }
            else // Verify
            {
                if (Signature == null || Signature.Length == 0)
                {
                    GuiLogMessage("Signature is null or empty. Please provide a valid signature.", NotificationLevel.Error);
                    return;
                }
                if (PublicKeyQ == null || PublicKeyQ.Length == 0)
                {
                    GuiLogMessage("Public Key is null or empty. Please provide a valid Public Key.", NotificationLevel.Error);
                    return;
                }

                bool isValid = VerifySignature(Message, Signature, PublicKeyQ);
                Verifysuccess = isValid;
                OnPropertyChanged(nameof(Verifysuccess));
                if (isValid)
                    VerificationResult = System.Text.Encoding.UTF8.GetString(Message);
                else
                    VerificationResult = null;
                OnPropertyChanged(nameof(VerificationResult));
            }

            ProgressChanged(1, 1);
        }

        private byte[] SignMessage(byte[] message, string privateKey)
        {
            // 初始化曲線參數
            ECDomainParameters domainParams = GetDomainParameters();

            BigInteger pK = new BigInteger(privateKey);
            // 創建私鑰參數
            ECPrivateKeyParameters privateKeyParams = new ECPrivateKeyParameters(pK, domainParams);

            // 創建ECDSA簽名器
            ECDsaSigner signer = new ECDsaSigner();

            // 初始化簽名器
            signer.Init(true, privateKeyParams);

            // 計算訊息的摘要 (e = H(m))
            var digest = GetDigest(_settings.HashAlgorithm);
            digest.BlockUpdate(message, 0, message.Length);
            byte[] hash = new byte[digest.GetDigestSize()];
            digest.DoFinal(hash, 0);

            // 使用摘要計算簽名
            BigInteger[] rs = signer.GenerateSignature(hash);

            // 將 r 和 s 轉換為 byte array 格式
            return ConvertSignatureToBytes(rs);
        }

        private bool VerifySignature(byte[] message, byte[] signature, string publicKeyQ)
        {
            // 解析簽名以獲取 r 和 s
            BigInteger[] rs = ConvertBytesToSignature(signature);
            BigInteger r = rs[0];
            BigInteger s = rs[1];

            // 初始化曲線參數
            ECDomainParameters domainParams = GetDomainParameters();

            // 將公鑰字串轉換為 ECPoint
            ECPoint q = ConvertStringToPoint(publicKeyQ);

            // 創建公鑰參數
            ECPublicKeyParameters publicKeyParams = new ECPublicKeyParameters(q, domainParams);

            // 創建ECDSA簽名器
            ECDsaSigner signer = new ECDsaSigner();

            // 初始化簽名器
            signer.Init(false, publicKeyParams);

            // 計算訊息的摘要 (e = H(m))
            var digest = GetDigest(_settings.HashAlgorithm);
            digest.BlockUpdate(message, 0, message.Length);
            byte[] hash = new byte[digest.GetDigestSize()];
            digest.DoFinal(hash, 0);

            // 使用摘要與 r 和 s 進行驗證
            bool isValid = signer.VerifySignature(hash, r, s);

            // 紀錄結果
            GuiLogMessage($"簽名驗證結果: {isValid}", NotificationLevel.Info);

            return isValid;
        }

        private IDigest GetDigest(int hashAlgorithm)
        {
            switch (hashAlgorithm)
            {
                case 0:
                    return new Sha1Digest();
                case 1:
                    return new Sha256Digest();
                case 2:
                    return new Sha384Digest();
                case 3:
                    return new Sha512Digest();
                default:
                    return new Sha3Digest(256);
            }
        }

        private ECDomainParameters GetDomainParameters()
        {
            string[] pab = CurvePAB.Split(',');
            var p = new BigInteger(pab[0].Trim(), 16);
            var a = new BigInteger(pab[1].Trim(), 16);
            var b = new BigInteger(pab[2].Trim(), 16);

            var curve = new FpCurve(p, a, b);
            string[] gCoords = GeneratorG.Trim('(', ')').Split(',');
            var g = curve.CreatePoint(new BigInteger(gCoords[0].Trim(), 16), new BigInteger(gCoords[1].Trim(), 16));

            return new ECDomainParameters(curve, g, OrderN);
        }

        private ECPoint ConvertStringToPoint(string publicKeyQ)
        {
            string[] coordinates = publicKeyQ.Trim('(', ')').Split(',');
            BigInteger x = new BigInteger(coordinates[0].Trim(), 16);
            BigInteger y = new BigInteger(coordinates[1].Trim(), 16);

            var curve = GetDomainParameters().Curve;
            return curve.CreatePoint(x, y);
        }

        private byte[] ConvertSignatureToBytes(BigInteger[] signature)
        {
            byte[] rBytes = signature[0].ToByteArray();
            byte[] sBytes = signature[1].ToByteArray();

            int maxLength = Math.Max(rBytes.Length, sBytes.Length);
            byte[] result = new byte[2 * maxLength];
            Buffer.BlockCopy(rBytes, 0, result, maxLength - rBytes.Length, rBytes.Length);
            Buffer.BlockCopy(sBytes, 0, result, 2 * maxLength - sBytes.Length, sBytes.Length);

            return result;
        }

        private BigInteger[] ConvertBytesToSignature(byte[] signature)
        {
            int len = signature.Length / 2;
            byte[] rBytes = new byte[len];
            byte[] sBytes = new byte[len];

            Buffer.BlockCopy(signature, 0, rBytes, 0, len);
            Buffer.BlockCopy(signature, len, sBytes, 0, len);

            BigInteger r = new BigInteger(1, rBytes);
            BigInteger s = new BigInteger(1, sBytes);

            return new BigInteger[] { r, s };
        }

        public void PostExecution() { }

        public void Stop() { }

        public void Initialize() { }

        public void Dispose() { }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }
    }
}