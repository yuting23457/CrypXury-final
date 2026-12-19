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
using System;
using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIKeyGenerator
{
    [PluginInfo(
        "PKI Key Generator",
        "Generate PKI key pair",
        "PKIKeyGenerator/userdoc.xml",
        new[] { "PKIKeyGenerator/images/PKIkeygem.png" }
    )]

    [ComponentCategory(ComponentCategory.Protocols)]

    public class PKIKeyGenerator : ICrypComponent
    {
        private readonly PKIKeyGeneratorSettings settings =
            new PKIKeyGeneratorSettings();

        private string _publicKey;
        private string _privateKey;
        private string _subject;

        [PropertyInfo(
            Direction.OutputData,
            "Public Key",
            "Generated public key",
            false)]
        public string PublicKey
        {
            get => _publicKey;
            private set
            {
                _publicKey = value;
                OnPropertyChanged("PublicKey");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Private Key",
            "Generated private key",
            false)]
        public string PrivateKey
        {
            get => _privateKey;
            private set
            {
                _privateKey = value;
                OnPropertyChanged("PrivateKey");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Subject",
            "X509 Subject",
            false)]
        public string Subject
        {
            get => _subject;
            private set
            {
                _subject = value;
                OnPropertyChanged("Subject");
            }
        }

        public void Execute()
        {
            Subject =
                $"CN={settings.UserName}\n" +
                $"E={settings.Email}\n" +
                $"O={settings.Organization}\n" +
                $"OU={settings.Department}\n" +
                $"C={settings.Country}";

            switch (settings.Algorithm)
            {
                case PKIKeyGeneratorSettings.KeyAlgorithm.RSA:
                    GenerateRSA();
                    break;

                case PKIKeyGeneratorSettings.KeyAlgorithm.ECDSA:
                    GenerateECDSA();
                    break;

                case PKIKeyGeneratorSettings.KeyAlgorithm.ML_DSA:
                    GenerateMLDSA();
                    break;
            }
        }

        private void GenerateRSA()
        {
            int keySize = 2048;

            switch (settings.Parameter)
            {
                case PKIKeyGeneratorSettings.KeyParameter.RSA_3072:
                    keySize = 3072;
                    break;

                case PKIKeyGeneratorSettings.KeyParameter.RSA_4096:
                    keySize = 4096;
                    break;
            }

            using (RSA rsa = RSA.Create())
            {
                rsa.KeySize = keySize;

                PublicKey =
                    SerializeRsaKey(
                        rsa.ExportParameters(false),
                        false,
                        keySize);

                PrivateKey =
                    SerializeRsaKey(
                        rsa.ExportParameters(true),
                        true,
                        keySize);
            }

            GuiLogMessage(
                $"RSA {keySize} key pair generated with RSA.Create().",
                NotificationLevel.Info);
        }

        private void GenerateECDSA()
        {
            ECCurve curve = ECCurve.NamedCurves.nistP256;
            string curveName = "P256";

            switch (settings.Parameter)
            {
                case PKIKeyGeneratorSettings.KeyParameter.ECDSA_P384:
                    curve = ECCurve.NamedCurves.nistP384;
                    curveName = "P384";
                    break;

                case PKIKeyGeneratorSettings.KeyParameter.ECDSA_P521:
                    curve = ECCurve.NamedCurves.nistP521;
                    curveName = "P521";
                    break;
            }

            using (ECDsa ecdsa = ECDsa.Create(curve))
            {
                PublicKey =
                    SerializeEcdsaKey(
                        ecdsa.ExportParameters(false),
                        false,
                        curveName);

                PrivateKey =
                    SerializeEcdsaKey(
                        ecdsa.ExportParameters(true),
                        true,
                        curveName);
            }

            GuiLogMessage(
                $"ECDSA {curveName} key pair generated with ECDsa.Create().",
                NotificationLevel.Info);
        }

        private void GenerateMLDSA()
        {
            string level = "44";

            switch (settings.Parameter)
            {
                case PKIKeyGeneratorSettings.KeyParameter.ML_DSA_65:
                    level = "65";
                    break;

                case PKIKeyGeneratorSettings.KeyParameter.ML_DSA_87:
                    level = "87";
                    break;
            }

            string keyId = Guid.NewGuid().ToString("N");

            PublicKey =
                "-----BEGIN CRYPXURY ML-DSA PUBLIC KEY-----\n" +
                "Algorithm: ML-DSA-" + level + "\n" +
                "Mode: TEACHING PLACEHOLDER\n" +
                "KeyId: " + keyId + "\n" +
                "-----END CRYPXURY ML-DSA PUBLIC KEY-----";

            PrivateKey =
                "-----BEGIN CRYPXURY ML-DSA PRIVATE KEY-----\n" +
                "Algorithm: ML-DSA-" + level + "\n" +
                "Mode: TEACHING PLACEHOLDER\n" +
                "KeyId: " + keyId + "\n" +
                "Secret: " + Convert.ToBase64String(Guid.NewGuid().ToByteArray()) + "\n" +
                "-----END CRYPXURY ML-DSA PRIVATE KEY-----";

            GuiLogMessage(
                "ML-DSA-" + level +
                " teaching placeholder generated. A production-ready ML-DSA library is required for real signatures.",
                NotificationLevel.Warning);
        }

        private string SerializeRsaKey(
            RSAParameters parameters,
            bool includePrivate,
            int keySize)
        {
            StringBuilder builder = new StringBuilder();

            builder.AppendLine(includePrivate
                ? "-----BEGIN CRYPXURY RSA PRIVATE KEY-----"
                : "-----BEGIN CRYPXURY RSA PUBLIC KEY-----");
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

            builder.Append(includePrivate
                ? "-----END CRYPXURY RSA PRIVATE KEY-----"
                : "-----END CRYPXURY RSA PUBLIC KEY-----");

            return builder.ToString();
        }

        private string SerializeEcdsaKey(
            ECParameters parameters,
            bool includePrivate,
            string curveName)
        {
            StringBuilder builder = new StringBuilder();

            builder.AppendLine(includePrivate
                ? "-----BEGIN CRYPXURY ECDSA PRIVATE KEY-----"
                : "-----BEGIN CRYPXURY ECDSA PUBLIC KEY-----");
            builder.AppendLine("Algorithm: ECDSA");
            builder.AppendLine("Curve: " + curveName);
            AppendParameter(builder, "QX", parameters.Q.X);
            AppendParameter(builder, "QY", parameters.Q.Y);

            if (includePrivate)
            {
                AppendParameter(builder, "D", parameters.D);
            }

            builder.Append(includePrivate
                ? "-----END CRYPXURY ECDSA PRIVATE KEY-----"
                : "-----END CRYPXURY ECDSA PUBLIC KEY-----");

            return builder.ToString();
        }

        private void AppendParameter(
            StringBuilder builder,
            string name,
            byte[] value)
        {
            builder.AppendLine(
                name + ": " +
                Convert.ToBase64String(value ?? new byte[0]));
        }

        public ISettings Settings => settings;

        public UserControl Presentation => null;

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
            PropertyChanged?.Invoke(
                this,
                new PropertyChangedEventArgs(name));
        }

        private void GuiLogMessage(
            string message,
            NotificationLevel level)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(
                    message,
                    this,
                    level));
        }
    }
}
