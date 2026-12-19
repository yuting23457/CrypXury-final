using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;
using System.Windows.Controls;
using System.Threading;

namespace CrypTool.Plugins.Attacker
{
    [Author("Your Name", "your.email@example.com", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("Attacker", "Attacker Plugin for Modifying Messages", "Attacker/userdoc.xml", new[] { "Attacker/attacker.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class Attacker : ICrypComponent
    {
        private readonly AttackerSettings _settings = new AttackerSettings();
        private string _inputMessage;
        private string _outputMessage;
        private string tamperStatus = "No tampering detected";
        private bool isPaused = true;

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private bool _canExecute = false;
        public bool CanExecute
        {
            get => _canExecute;
            set
            {
                if (_canExecute != value)
                {
                    _canExecute = value;
                    OnPropertyChanged(nameof(CanExecute));
                }
            }
        }

        [PropertyInfo(Direction.InputData, "Original Message", "The original message before tampering.")]
        public string InputMessage
        {
            get => _inputMessage;
            set
            {
                _inputMessage = value;
                OnPropertyChanged(nameof(InputMessage));
            }
        }

        [PropertyInfo(Direction.OutputData, "Tampered Message", "The tampered message after modification.")]
        public string TamperedMessage
        {
            get => _outputMessage;
            set
            {
                _outputMessage = value;
                OnPropertyChanged(nameof(TamperedMessage));
            }
        }
        public string TamperStatus
        {
            get { return tamperStatus; }
            set
            {
                if (tamperStatus != value)
                {
                    tamperStatus = value;
                    OnPropertyChanged(nameof(TamperStatus)); // 通知 UI 更新
                }
            }
        }

        public ISettings Settings => _settings;

        // XAML UI
        public UserControl Presentation => new AttackMsg(this);

        public void Execute()
        {
            CanExecute = true;
            while (isPaused)
            {
                Thread.Sleep(100);
            }
        }

        private void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        public void continueExecute()
        {
            isPaused = false;
        }

        public void Initialize()
        {
            CanExecute = false;
            isPaused = true;
        }
        public void PostExecution() { }
        public void Stop()
        {
            CanExecute = false;
            isPaused = false;
        }
        public void Dispose() { }

        public void PreExecution()
        {
        }
    }
}