using System;
using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Asn1;

namespace CrypTool.Plugins.ML_DSA_key_skEncode
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ML_DSA Key (with skEncode)",
                "Generates ML-DSA key pairs and exposes skEncode(ρ,K,tr,s1,s2,t0)",
                "ML_DSA/userdoc.xml",
                new[] { "ML_DSA_key_skEncode/Images/key.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ML_DSA_key_skEncode : ICrypComponent
    {
        private readonly ML_DSA_key_skEncodeSettings _settings = new ML_DSA_key_skEncodeSettings();

        #region Data Properties
        [PropertyInfo(Direction.OutputData, "Public Key (Base64)", "Generated ML-DSA public key in Base64 encoding")]
        public string PublicKeyBase64 { get; set; }

        [PropertyInfo(Direction.OutputData, "Private Key (Base64)", "Generated ML-DSA private key in Base64 encoding")]
        public string PrivateKeyBase64 { get; set; }

        [PropertyInfo(Direction.OutputData, "Public Key Length (bytes)", "Length of the generated public key in bytes")]
        public int PublicKeyLength { get; set; }

        [PropertyInfo(Direction.OutputData, "Private Key Length (bytes)", "Length of the generated private key in bytes")]
        public int PrivateKeyLength { get; set; }

        [PropertyInfo(Direction.OutputData, "Random Value (Base64)", "32 random bytes generated for inspection")]
        public string RandomValueBase64 { get; set; }

        // === skEncode 欄位輸出 ===
        [PropertyInfo(Direction.OutputData, "rho (Base64)", "ρ (rho) in Base64")]
        public string RhoBase64 { get; set; }

        [PropertyInfo(Direction.OutputData, "K (Base64)", "K in Base64")]
        public string KBase64 { get; set; }

        [PropertyInfo(Direction.OutputData, "tr (Base64)", "tr in Base64")]
        public string TrBase64 { get; set; }

        [PropertyInfo(Direction.OutputData, "s1 (Base64)", "s1 in Base64")]
        public string S1Base64 { get; set; }

        [PropertyInfo(Direction.OutputData, "s2 (Base64)", "s2 in Base64")]
        public string S2Base64 { get; set; }

        [PropertyInfo(Direction.OutputData, "t0 (Base64)", "t0 in Base64")]
        public string T0Base64 { get; set; }
        #endregion

        #region IPlugin Members
        public ISettings Settings => _settings;
        public UserControl Presentation => null;
        public void PreExecution() { }
        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                var random = new SecureRandom(new CryptoApiRandomGenerator());

                // 額外輸出隨機值 (32 bytes)
                byte[] randomBytes = new byte[32];
                random.NextBytes(randomBytes);
                RandomValueBase64 = Convert.ToBase64String(randomBytes);

                // 選擇 ML-DSA 參數集
                var method = _settings.SelectedMethod;
                var param = MLDsaParameters.ml_dsa_44;
                if (method == "ml_dsa_65") param = MLDsaParameters.ml_dsa_65;
                else if (method == "ml_dsa_87") param = MLDsaParameters.ml_dsa_87;

                var keyGenParameters = new MLDsaKeyGenerationParameters(random, param);
                var keyPairGen = new MLDsaKeyPairGenerator();
                keyPairGen.Init(keyGenParameters);
                var keyPair = keyPairGen.GenerateKeyPair();

                var pubKey = (MLDsaPublicKeyParameters)keyPair.Public;
                var privKey = (MLDsaPrivateKeyParameters)keyPair.Private;

                // 轉成 PKCS#8 (私鑰) 和 X.509 (公鑰)
                var privInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privKey);
                var privKeyBytes = privInfo.GetDerEncoded();
                var pubInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pubKey);
                var pubKeyBytes = pubInfo.GetDerEncoded();

                PublicKeyBase64 = Convert.ToBase64String(pubKeyBytes);
                PrivateKeyBase64 = Convert.ToBase64String(privKeyBytes);
                PublicKeyLength = pubKeyBytes.Length;
                PrivateKeyLength = privKeyBytes.Length;

                // === 使用 ASN.1 解析 skEncode 欄位 ===
                try
                {
                    Asn1Object parsed = privInfo.ParsePrivateKey();
                    if (parsed is Asn1Sequence seq && seq.Count >= 6)
                    {
                        byte[] rho = ((DerOctetString)seq[0]).GetOctets();
                        byte[] k = ((DerOctetString)seq[1]).GetOctets();
                        byte[] tr = ((DerOctetString)seq[2]).GetOctets();
                        byte[] s1 = ((DerOctetString)seq[3]).GetOctets();
                        byte[] s2 = ((DerOctetString)seq[4]).GetOctets();
                        byte[] t0 = ((DerOctetString)seq[5]).GetOctets();

                        RhoBase64 = Convert.ToBase64String(rho);
                        KBase64 = Convert.ToBase64String(k);
                        TrBase64 = Convert.ToBase64String(tr);
                        S1Base64 = Convert.ToBase64String(s1);
                        S2Base64 = Convert.ToBase64String(s2);
                        T0Base64 = Convert.ToBase64String(t0);

                        GuiLogMessage("Extracted skEncode fields via ASN.1 parse.", NotificationLevel.Info);
                    }
                    else
                    {
                        GuiLogMessage("Unexpected private key structure — could not extract skEncode fields.", NotificationLevel.Warning);
                    }

                    // 通知屬性更新
                    OnPropertyChanged(nameof(RhoBase64));
                    OnPropertyChanged(nameof(KBase64));
                    OnPropertyChanged(nameof(TrBase64));
                    OnPropertyChanged(nameof(S1Base64));
                    OnPropertyChanged(nameof(S2Base64));
                    OnPropertyChanged(nameof(T0Base64));
                }
                catch (Exception exInner)
                {
                    GuiLogMessage($"Failed to extract skEncode fields via ASN.1: {exInner.Message}", NotificationLevel.Warning);
                }

                // 更新 UI
                OnPropertyChanged(nameof(PublicKeyBase64));
                OnPropertyChanged(nameof(PrivateKeyBase64));
                OnPropertyChanged(nameof(PublicKeyLength));
                OnPropertyChanged(nameof(PrivateKeyLength));
                OnPropertyChanged(nameof(RandomValueBase64));

                GuiLogMessage($"Generated ML-DSA key pair using {method}.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Key generation failed: {ex.Message}", NotificationLevel.Error);
            }
            ProgressChanged(1, 1);
        }
        #endregion

        #region Event Handling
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
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }
        #endregion
    }
}
