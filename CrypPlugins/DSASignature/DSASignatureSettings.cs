using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Attributes;

namespace DSASignature
{
    public class DSASignatureSettings : ISettings
    {
        private OperationMode _operationMode = OperationMode.Sign;

        [TaskPane("Operation Mode", "Operation Mode Tooltip", null, 1, false, ControlType.ComboBox, new string[] { "Sign", "Verify" })]
        public OperationMode OperationMode
        {
            get => _operationMode;
            set
            {
                if (_operationMode != value)
                {
                    _operationMode = value;
                    OnPropertyChanged(nameof(OperationMode));
                }
            }
        }

        public void UpdateTaskPaneVisibility() {}

        public event PropertyChangedEventHandler PropertyChanged;
        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        public void Initialize() {}
    }
}
