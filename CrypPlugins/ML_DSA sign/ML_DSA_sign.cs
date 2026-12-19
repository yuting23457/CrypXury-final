using System;
using System.ComponentModel;
using System.Text;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace CrypTool.Plugins.ML_DSA_sign
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ML_DSA Sign", "Signs a message using ML-DSA", "ML_DSA_sign/userdoc.xml", new[] { "ML_DSA sign/Images/ml-dsa.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class ML_DSA_sign : ICrypComponent
    {
        private readonly ML_DSA_signSettings settings = new ML_DSA_signSettings();

        // ===== AI teaching information =====
        private string _algorithmInfo;
        private string _inputDataInfo;
        private string _parametersInfo;
        private string _outputDataInfo;
        private string _executionResult;

        #region Properties

        [PropertyInfo(Direction.InputData, "Message", "Message to be signed", true)]
        public string Message { get; set; }

        [PropertyInfo(Direction.InputData, "Private Key", "Private Key (Base64 ASN.1 DER)", true)]
        public string PrivateKey { get; set; }

        [PropertyInfo(Direction.OutputData, "Signature", "Generated Signature (Hex)", true)]
        public string Signature { get; set; }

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

        #region Standard CrypTool Plugin Stuff

        public ISettings Settings => settings;
        public UserControl Presentation => null;
        public void Initialize() { }
        public void Dispose() { }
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

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        #endregion

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                var data = Encoding.UTF8.GetBytes(Message ?? string.Empty);

                // 1. 從 Base64 載入私鑰
                byte[] privKeyBytes = Convert.FromBase64String(PrivateKey);
                AsymmetricKeyParameter privKeyParam = PrivateKeyFactory.CreateKey(privKeyBytes);

                // 2. 從私鑰物件提取參數集，避免 mismatch
                MLDsaParameters param = null;
                if (privKeyParam is MLDsaPrivateKeyParameters mlPrivKey)
                {
                    param = mlPrivKey.Parameters;
                }

                // 3. 如果私鑰沒有帶參數（理論上不會），則用設定檔作 fallback
                if (param == null)
                {
                    switch (settings.SelectedParameter)
                    {
                        case "ml_dsa_65":
                            param = MLDsaParameters.ml_dsa_65;
                            break;
                        case "ml_dsa_87":
                            param = MLDsaParameters.ml_dsa_87;
                            break;
                        default:
                            param = MLDsaParameters.ml_dsa_44;
                            break;
                    }
                }

                // 4. 建立簽章器
                var signer = new MLDsaSigner(param, deterministic: true);
                signer.Init(true, privKeyParam);
                signer.BlockUpdate(data, 0, data.Length);
                byte[] signature = signer.GenerateSignature();

                // 5. 輸出 HEX 格式簽章
                Signature = BitConverter.ToString(signature).Replace("-", "");
                OnPropertyChanged(nameof(Signature));

                // AI teaching information
                // =====================================================

                string algorithmName;

                if (param == MLDsaParameters.ml_dsa_65)
                {
                    algorithmName = "ML-DSA-65";
                }
                else if (param == MLDsaParameters.ml_dsa_87)
                {
                    algorithmName = "ML-DSA-87";
                }
                else
                {
                    algorithmName = "ML-DSA-44";
                }

                AlgorithmInfo =
                    algorithmName;

                InputDataInfo =
                    $"Message: {Message ?? string.Empty}; " +
                    $"Message Length: {data.Length} bytes; " +
                    $"Private Key provided for signing: {privKeyBytes.Length} bytes";

                ParametersInfo =
                    $"Parameter Set: {algorithmName}; " +
                    $"Signing Mode: Deterministic; " +
                    $"Message Encoding: UTF-8";

                OutputDataInfo =
                    $"Digital Signature generated; " +
                    $"Signature Length: {signature.Length} bytes; " +
                    $"Signature Format: Hexadecimal";

                ExecutionResult =
                    $"{algorithmName} digital signature generation completed successfully. " +
                    $"The message was signed using the private key.";

                GuiLogMessage("Signature successfully created.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Signing failed: {ex.Message}", NotificationLevel.Error);
            }

            ProgressChanged(1, 1);
        }
    }
}
