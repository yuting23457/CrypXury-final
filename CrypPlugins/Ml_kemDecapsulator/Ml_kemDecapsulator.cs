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
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Encoders;
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Windows.Controls;

namespace CrypTool.Plugins.Ml_kemDecapsulator
{
    // HOWTO: Plugin developer HowTo can be found here: https://github.com/CrypToolProject/CrypTool-2/wiki/Developer-HowTo

    // HOWTO: Change author name, email address, organization and URL.
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    // HOWTO: Change plugin caption (title to appear in CT2) and tooltip.
    // You can (and should) provide a user documentation as XML file and an own icon.
    [PluginInfo("Ml_kemDecapsulator", "Subtract one number from another", "Ml_kemDecapsulator/userdoc.xml", new[] { "Ml_kemDecapsulator/images/decapsulator.png" })]
    // HOWTO: Change category to one that fits to your plugin. Multiple categories are allowed.
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class Ml_kemDecapsulator : ICrypComponent
    {
        #region Private Variables

        // HOWTO: You need to adapt the settings class as well, see the corresponding file.
        private readonly Ml_kemDecapsulatorSettings _settings = new Ml_kemDecapsulatorSettings();

        // ===== AI teaching inputs =====
        private byte[] _originalPublicKey;
        private byte[] _originalSharedSecret;

        // ===== AI teaching outputs =====
        private string _algorithmInfo;
        private string _inputDataInfo;
        private string _parametersInfo;
        private string _outputDataInfo;
        private string _executionResult;

        #endregion

        #region Data Properties

        /// <summary>
        /// HOWTO: Input interface to read the input data. 
        /// You can add more input properties of other type if needed.
        /// </summary>
        [PropertyInfo(Direction.InputData, "PrivateKey", "The recipient's private key.")]
        public byte[] PrivateKey { get; set; }

        [PropertyInfo(Direction.InputData, "Ciphertext", "The encapsulated ciphertext.")]
        public byte[] Ciphertext { get; set; }

        /// <summary>
        /// HOWTO: Output interface to write the output data.
        /// You can add more output properties ot other type if needed.
        /// </summary>


        [PropertyInfo(Direction.OutputData, "SharedSecret", "The shared secret.")]
        public byte[] SharedSecret { get; set; }

        // ===== AI teaching inputs =====

        [PropertyInfo(
            Direction.InputData,
            "Original Public Key",
            "Public key generated during key generation. Used only for AI teaching.")]
        public byte[] OriginalPublicKey
        {
            get => _originalPublicKey;
            set
            {
                _originalPublicKey = value;
                OnPropertyChanged(nameof(OriginalPublicKey));
            }
        }

        [PropertyInfo(
            Direction.InputData,
            "Original Shared Secret",
            "Shared secret generated during encapsulation. Used only for AI teaching.")]
        public byte[] OriginalSharedSecret
        {
            get => _originalSharedSecret;
            set
            {
                _originalSharedSecret = value;
                OnPropertyChanged(nameof(OriginalSharedSecret));
            }
        }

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

        /// <summary>
        /// Provide plugin-related parameters (per instance) or return null.
        /// </summary>
        public ISettings Settings => _settings;

        /// <summary>
        /// Provide custom presentation to visualize the execution or return null.
        /// </summary>
        public UserControl Presentation
        {
            get { return null; }
        }

        /// <summary>
        /// Called once when workflow execution starts.
        /// </summary>
        public void PreExecution()
        {
            AlgorithmInfo = null;
            InputDataInfo = null;
            ParametersInfo = null;
            OutputDataInfo = null;
            ExecutionResult = null;
        }

        /// <summary>
        /// Called every time this plugin is run in the workflow execution.
        /// </summary>
        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                var param = MLKemParameters.ml_kem_512;

                switch (_settings.ML_KEMType)
                {
                    case 0:
                        param = MLKemParameters.ml_kem_512;
                        break;
                    case 1:
                        param = MLKemParameters.ml_kem_768;
                        break;
                    case 2:
                        param = MLKemParameters.ml_kem_1024;
                        break;
                }

                if (PrivateKey == null)
                {
                    GuiLogMessage("Error: Private key is null. Cannot continue.", NotificationLevel.Error);
                    return;
                }
                var decapsulator = new MLKemDecapsulator(param);
                decapsulator.Init(MLKemPrivateKeyParameters.FromEncoding(param, PrivateKey));            

                SharedSecret = new byte[decapsulator.SecretLength];
                decapsulator.Decapsulate(Ciphertext, 0, Ciphertext.Length, SharedSecret, 0, SharedSecret.Length);

                // AI teaching information
                string algorithmName;

                switch (_settings.ML_KEMType)
                {
                    case 0:
                        algorithmName = "ML-KEM-512";
                        break;

                    case 1:
                        algorithmName = "ML-KEM-768";
                        break;

                    case 2:
                        algorithmName = "ML-KEM-1024";
                        break;

                    default:
                        algorithmName = "ML-KEM-512";
                        break;
                }

                // Compare K from Encapsulation with K' from Decapsulation
                bool sharedSecretsMatch = false;

                if (OriginalSharedSecret != null &&
                    SharedSecret != null &&
                    OriginalSharedSecret.Length == SharedSecret.Length)
                {
                    sharedSecretsMatch =
                        OriginalSharedSecret.SequenceEqual(SharedSecret);
                }

                AlgorithmInfo =
                    algorithmName;

                InputDataInfo =
                    $"Template Flow: Key Generation followed by Encapsulation and Decapsulation; " +
                    $"Public Key from Key Generation: " +
                    $"{(OriginalPublicKey == null ? 0 : OriginalPublicKey.Length)} bytes; " +
                    $"Private Key used for Decapsulation: {PrivateKey.Length} bytes; " +
                    $"KEM Ciphertext from Encapsulation: {Ciphertext.Length} bytes; " +
                    $"Original Shared Secret K from Encapsulation (Hex): " +
                    $"{BytesToHex(OriginalSharedSecret)}";

                ParametersInfo =
                    $"Parameter Set: {algorithmName}; " +
                    $"Shared Secret Length: {SharedSecret.Length} bytes";

                OutputDataInfo =
                    $"Decapsulated Shared Secret K' (Hex): {BytesToHex(SharedSecret)}; " +
                    $"Shared Secret Match (K == K'): {sharedSecretsMatch}";

                ExecutionResult =
                    sharedSecretsMatch
                    ? $"{algorithmName} complete KEM workflow completed successfully. " +
                      $"Key generation, encapsulation, and decapsulation were performed, " +
                      $"and the shared secret K from encapsulation matches the shared secret K' from decapsulation."
                    : $"{algorithmName} decapsulation completed, but the shared secret K " +
                      $"from encapsulation does not match the shared secret K' from decapsulation.";

                GuiLogMessage("Decapsulation successful", NotificationLevel.Info);
                GuiLogMessage($"Shared secret length: {SharedSecret.Length} bytes", NotificationLevel.Debug);

                OnPropertyChanged(nameof(SharedSecret));
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during ML-KEM decapsulation: {ex.Message}", NotificationLevel.Error);
            }
        }

        /// <summary>
        /// Called once after workflow execution has stopped.
        /// </summary>
        public void PostExecution()
        {
        }

        /// <summary>
        /// Triggered time when user clicks stop button.
        /// Shall abort long-running execution.
        /// </summary>
        public void Stop()
        {
        }

        /// <summary>
        /// Called once when plugin is loaded into editor workspace.
        /// </summary>
        public void Initialize()
        {
        }

        /// <summary>
        /// Called once when plugin is removed from editor workspace.
        /// </summary>
        public void Dispose()
        {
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

        private string BytesToHex(byte[] data)
        {
            if (data == null || data.Length == 0)
            {
                return "(empty)";
            }

            return BitConverter.ToString(data).Replace("-", "");
        }

        #endregion
    }
}
