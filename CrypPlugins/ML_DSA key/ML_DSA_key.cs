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

namespace CrypTool.Plugins.ML_DSA_key_generator
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ML_DSA Key Generator", "Generates ML-DSA key pairs", "ML_DSA/userdoc.xml", new[] { "ML_DSA key/Images/ml-dsa.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ML_DSA_key_generator : ICrypComponent
    {
        private readonly ML_DSA_key_generatorSettings _settings = new ML_DSA_key_generatorSettings();

        // ===== AI teaching information =====
        private string _algorithmInfo;
        private string _inputDataInfo;
        private string _parametersInfo;
        private string _outputDataInfo;
        private string _executionResult;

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

        // ===== AI teaching outputs =====

        [PropertyInfo(
            Direction.OutputData,
            "Algorithm",
            "Algorithm information for AI teaching.")]
        public string AlgorithmInfo
        {
            get => _algorithmInfo;
            private set
            {
                _algorithmInfo = value;
                OnPropertyChanged(nameof(AlgorithmInfo));
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Input Data",
            "Input information for AI teaching.")]
        public string InputDataInfo
        {
            get => _inputDataInfo;
            private set
            {
                _inputDataInfo = value;
                OnPropertyChanged(nameof(InputDataInfo));
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Parameters",
            "Parameter information for AI teaching.")]
        public string ParametersInfo
        {
            get => _parametersInfo;
            private set
            {
                _parametersInfo = value;
                OnPropertyChanged(nameof(ParametersInfo));
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Output Data",
            "Output information for AI teaching.")]
        public string OutputDataInfo
        {
            get => _outputDataInfo;
            private set
            {
                _outputDataInfo = value;
                OnPropertyChanged(nameof(OutputDataInfo));
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Execution Result",
            "Execution result for AI teaching.")]
        public string ExecutionResult
        {
            get => _executionResult;
            private set
            {
                _executionResult = value;
                OnPropertyChanged(nameof(ExecutionResult));
            }
        }

        #endregion

        #region IPlugin Members

        public ISettings Settings => _settings;
        public UserControl Presentation => null;
        public void PreExecution()
        {
            AlgorithmInfo = null;
            InputDataInfo = null;
            ParametersInfo = null;
            OutputDataInfo = null;
            ExecutionResult = null;
        }
        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                // ✅ 使用 CryptoApiRandomGenerator 確保真正隨機
                var random = new SecureRandom(new CryptoApiRandomGenerator());

                // 額外輸出隨機值 (32 bytes)
                byte[] randomBytes = new byte[32];
                random.NextBytes(randomBytes);
                RandomValueBase64 = Convert.ToBase64String(randomBytes);

                // Select ML-DSA parameter set from settings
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

                // ✅ 輸出 PKCS#8 (私鑰) 和 X.509 (公鑰)
                var privInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privKey);
                var privKeyBytes = privInfo.GetDerEncoded();

                var pubInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pubKey);
                var pubKeyBytes = pubInfo.GetDerEncoded();

                PublicKeyBase64 = Convert.ToBase64String(pubKeyBytes);
                PrivateKeyBase64 = Convert.ToBase64String(privKeyBytes);

                PublicKeyLength = pubKeyBytes.Length;
                PrivateKeyLength = privKeyBytes.Length;

                // ===== AI teaching information =====

                string algorithmName;

                switch (method)
                {
                    case "ml_dsa_65":
                        algorithmName = "ML-DSA-65";
                        break;

                    case "ml_dsa_87":
                        algorithmName = "ML-DSA-87";
                        break;

                    default:
                        algorithmName = "ML-DSA-44";
                        break;
                }

                AlgorithmInfo =
                    algorithmName;

                InputDataInfo =
                    "No external message input is required during key generation. " +
                    "A fresh ML-DSA key pair is generated.";

                ParametersInfo =
                    $"Parameter Set: {algorithmName}; " +
                    $"Public Key Length: {PublicKeyLength} bytes; " +
                    $"Private Key Length: {PrivateKeyLength} bytes";

                OutputDataInfo =
                    $"Public Key generated: {PublicKeyLength} bytes; " +
                    $"Private Key generated: {PrivateKeyLength} bytes";

                ExecutionResult =
                    $"{algorithmName} key generation completed successfully.";

                // 觸發更新通知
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
