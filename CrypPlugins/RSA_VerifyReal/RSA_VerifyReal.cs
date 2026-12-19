using System;
using System.ComponentModel;
using System.ComponentModel.Design;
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

namespace CrypTool.Plugins.RSA_VerifyReal
{
    [Author("Your Name", "you@example.com", "Your Org", "https://example.com")]
    [PluginInfo("RSA Verify (Real)", "RSA verification with padding (PKCS#1 v1.5 / PSS)",
        "RSA_VerifyReal/userdoc.xml", new[] { "RSA_VerifyReal/Images/verify.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class RSA_VerifyReal : ICrypComponent
    {
        private readonly RSAVerifyRealSettings settings = new RSAVerifyRealSettings();

        #region Properties

        [PropertyInfo(Direction.InputData, "Message", "Message to be verified", true)]
        public string Message { get; set; }

        [PropertyInfo(Direction.InputData, "Public Key (PEM/Base64)", "RSA Public Key", true)]
        public string PublicKey { get; set; }

        [PropertyInfo(Direction.InputData, "Signature", "Signature (Base64)", true)]
        public string Signature { get; set; }

        [PropertyInfo(Direction.OutputData, "Verification", "Verification Result (true/false)", true)]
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
                byte[] sig = Convert.FromBase64String(Signature ?? string.Empty);

                // 1. Parse public key
                AsymmetricKeyParameter publicKey = ParsePublicKey(PublicKey);

                // 2. Create signer
                ISigner verifier = CreateSigner();

                // ---- 驗章 ----
                verifier.Init(false, publicKey);
                verifier.BlockUpdate(data, 0, data.Length);
                Verification = verifier.VerifySignature(sig);

                OnPropertyChanged(nameof(Verification));
                GuiLogMessage("Verification: " + Verification, NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"RSA Verification failed: {ex.Message}", NotificationLevel.Error);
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
