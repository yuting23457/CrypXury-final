using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKICAKeyGenerator
{
    [PluginInfo("PKI CA Key Generator", "Generate a reusable CA key pair", "PKICAKeyGenerator/userdoc.xml", new[] { "PKICAKeyGenerator/images/PKICAKey.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKICAKeyGenerator : ICrypComponent
    {
        private readonly PKICAKeyGeneratorSettings settings = new PKICAKeyGeneratorSettings();
        private readonly PKICAKeyGeneratorPresentation presentation = new PKICAKeyGeneratorPresentation();
        private string caPublicKey;
        private string caPrivateKey;
        private string issuer;

        [PropertyInfo(Direction.OutputData, "CA Public Key", "Generated CA public key", false)]
        public string CAPublicKey
        {
            get => caPublicKey;
            private set { caPublicKey = value; OnPropertyChanged("CAPublicKey"); }
        }

        [PropertyInfo(Direction.OutputData, "CA Private Key", "Generated CA private key", false)]
        public string CAPrivateKey
        {
            get => caPrivateKey;
            private set { caPrivateKey = value; OnPropertyChanged("CAPrivateKey"); }
        }

        [PropertyInfo(Direction.OutputData, "Issuer", "CA issuer name", false)]
        public string Issuer
        {
            get => issuer;
            private set { issuer = value; OnPropertyChanged("Issuer"); }
        }

        public void Execute()
        {
            Issuer = settings.Issuer;

            if (settings.Algorithm == PKICAKeyGeneratorSettings.CaAlgorithm.ECDSA)
            {
                using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
                {
                    CAPublicKey = SerializeEcdsaKey(ecdsa.ExportParameters(false), false, "P256");
                    CAPrivateKey = SerializeEcdsaKey(ecdsa.ExportParameters(true), true, "P256");
                }

                presentation.UpdateStatus(Issuer, "ECDSA P-256");
            }
            else
            {
                using (RSA rsa = RSA.Create())
                {
                    int keySize = GetRsaKeySize();
                    rsa.KeySize = keySize;
                    CAPublicKey = SerializeRsaKey(rsa.ExportParameters(false), false, keySize);
                    CAPrivateKey = SerializeRsaKey(rsa.ExportParameters(true), true, keySize);
                }

                presentation.UpdateStatus(Issuer, "RSA " + GetRsaKeySize());
            }
        }

        private int GetRsaKeySize()
        {
            switch (settings.KeySize)
            {
                case PKICAKeyGeneratorSettings.RsaKeySize.RSA3072:
                    return 3072;

                case PKICAKeyGeneratorSettings.RsaKeySize.RSA4096:
                    return 4096;

                default:
                    return 2048;
            }
        }

        private string SerializeRsaKey(RSAParameters parameters, bool includePrivate, int keySize)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine(includePrivate ? "-----BEGIN CRYPXURY RSA PRIVATE KEY-----" : "-----BEGIN CRYPXURY RSA PUBLIC KEY-----");
            builder.AppendLine("Algorithm: RSA");
            builder.AppendLine("KeySize: " + keySize);
            AppendParameter(builder, "Modulus", parameters.Modulus);
            AppendParameter(builder, "Exponent", parameters.Exponent);

            if (includePrivate)
            {
                AppendParameter(builder, "D", parameters.D);
                AppendParameter(builder, "P", parameters.P);
                AppendParameter(builder, "Q", parameters.Q);
                AppendParameter(builder, "DP", parameters.DP);
                AppendParameter(builder, "DQ", parameters.DQ);
                AppendParameter(builder, "InverseQ", parameters.InverseQ);
            }

            builder.Append(includePrivate ? "-----END CRYPXURY RSA PRIVATE KEY-----" : "-----END CRYPXURY RSA PUBLIC KEY-----");
            return builder.ToString();
        }

        private string SerializeEcdsaKey(ECParameters parameters, bool includePrivate, string curveName)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine(includePrivate ? "-----BEGIN CRYPXURY ECDSA PRIVATE KEY-----" : "-----BEGIN CRYPXURY ECDSA PUBLIC KEY-----");
            builder.AppendLine("Algorithm: ECDSA");
            builder.AppendLine("Curve: " + curveName);
            AppendParameter(builder, "QX", parameters.Q.X);
            AppendParameter(builder, "QY", parameters.Q.Y);

            if (includePrivate)
            {
                AppendParameter(builder, "D", parameters.D);
            }

            builder.Append(includePrivate ? "-----END CRYPXURY ECDSA PRIVATE KEY-----" : "-----END CRYPXURY ECDSA PUBLIC KEY-----");
            return builder.ToString();
        }

        private void AppendParameter(StringBuilder builder, string name, byte[] value)
        {
            builder.AppendLine(name + ": " + Convert.ToBase64String(value ?? new byte[0]));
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

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}
