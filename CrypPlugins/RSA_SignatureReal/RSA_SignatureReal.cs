using System;
using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;

namespace CrypTool.Plugins.RSASignatureReal
{
    [Author("Your Name", "you@example.com", "Your Org", "https://example.com")]
    [PluginInfo("RSA Signature (Real)", "RSA signing with padding (PKCS#1 v1.5 / PSS)",
        "RSASignatureReal/userdoc.xml", new[] { "RSA_SignatureReal/Images/icon.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class RSASignatureReal : ICrypComponent
    {
        private readonly RSASignatureRealSettings settings = new RSASignatureRealSettings();

        #region Properties

        [PropertyInfo(Direction.InputData, "Message", "Message to be signed", true)]
        public string Message { get; set; }

        [PropertyInfo(Direction.InputData, "Private Key (PEM/Base64)", "RSA Private Key", true)]
        public string PrivateKey { get; set; }

        [PropertyInfo(Direction.InputData, "Public Key (PEM/Base64)", "RSA Public Key (optional, for verify)", false)]
        public string PublicKey { get; set; }

        [PropertyInfo(Direction.OutputData, "Signature", "Generated Signature (Base64)", true)]
        public string Signature { get; set; }

        [PropertyInfo(Direction.OutputData, "Verification", "Verification Result (true/false)", false)]
        public bool Verification { get; set; }

        #endregion

        #region Standard CrypTool Plugin Stuff

        public ISettings Settings => settings;
        public UserControl Presentation => null;
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }
        public void Stop() { }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }

        #endregion

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                byte[] data = Encoding.UTF8.GetBytes(Message ?? string.Empty);

                // 1. Parse private key
                AsymmetricKeyParameter privateKey = ParsePrivateKey(PrivateKey);

                // 2. Create signer
                ISigner signer = CreateSigner();

                // ---- 簽章 ----
                signer.Init(true, privateKey);
                signer.BlockUpdate(data, 0, data.Length);
                byte[] sig = signer.GenerateSignature();

                Signature = Convert.ToBase64String(sig);
                OnPropertyChanged(nameof(Signature));
                GuiLogMessage("Signature successfully created.", NotificationLevel.Info);

                // ---- 驗章 (如果有提供 PublicKey) ----
                Verification = false;
                if (!string.IsNullOrEmpty(PublicKey))
                {
                    AsymmetricKeyParameter publicKey = ParsePublicKey(PublicKey);
                    signer.Init(false, publicKey);
                    signer.BlockUpdate(data, 0, data.Length);
                    Verification = signer.VerifySignature(sig);
                    OnPropertyChanged(nameof(Verification));
                    GuiLogMessage("Verification: " + Verification, NotificationLevel.Info);
                }
            }
            catch (Exception ex)
            {
                GuiLogMessage($"RSA Signing failed: {ex.Message}", NotificationLevel.Error);
            }
            ProgressChanged(1, 1);
        }

        private ISigner CreateSigner()
        {
            IDigest digest;
            switch (settings.SelectedHash)
            {
                case "SHA-512":
                    digest = new Sha512Digest();
                    break;
                case "SHA-1":
                    digest = new Sha1Digest();
                    break;
                default:
                    digest = new Sha256Digest();
                    break;
            }

            if (settings.PaddingMode == "PSS")
            {
                return new PssSigner(new RsaEngine(), digest, digest.GetDigestSize());
            }
            else
            {
                return new RsaDigestSigner(digest);
            }
        }

        #region Key Parsing

        private AsymmetricKeyParameter ParsePrivateKey(string keyString)
        {
            if (string.IsNullOrWhiteSpace(keyString))
                throw new ArgumentException("PrivateKey is empty");

            if (keyString.Contains("-----BEGIN"))
            {
                using (var sr = new StringReader(keyString))
                {
                    var pemReader = new PemReader(sr);
                    object obj = pemReader.ReadObject();
                    if (obj is AsymmetricCipherKeyPair kp)
                        return kp.Private;
                    if (obj is AsymmetricKeyParameter akp)
                        return akp;
                }
            }

            var der = Convert.FromBase64String(ExtractPemBase64(keyString) ?? keyString.Trim());
            return PrivateKeyFactory.CreateKey(der);
        }

        private AsymmetricKeyParameter ParsePublicKey(string keyString)
        {
            if (string.IsNullOrWhiteSpace(keyString))
                throw new ArgumentException("PublicKey is empty");

            if (keyString.Contains("-----BEGIN"))
            {
                using (var sr = new StringReader(keyString))
                {
                    var pemReader = new PemReader(sr);
                    object obj = pemReader.ReadObject();
                    if (obj is AsymmetricKeyParameter akp && !akp.IsPrivate)
                        return akp;
                    if (obj is AsymmetricCipherKeyPair kp)
                        return kp.Public;
                }
            }

            var der = Convert.FromBase64String(ExtractPemBase64(keyString) ?? keyString.Trim());
            return PublicKeyFactory.CreateKey(der);
        }

        private string ExtractPemBase64(string pem)
        {
            if (string.IsNullOrEmpty(pem) || !pem.Contains("-----BEGIN")) return null;
            using (var sr = new StringReader(pem))
            {
                string line;
                bool inBase64 = false;
                var sb = new StringBuilder();
                while ((line = sr.ReadLine()) != null)
                {
                    if (line.StartsWith("-----BEGIN")) { inBase64 = true; continue; }
                    if (line.StartsWith("-----END")) break;
                    if (inBase64) sb.Append(line.Trim());
                }
                return sb.ToString();
            }
        }

        #endregion
    }
}