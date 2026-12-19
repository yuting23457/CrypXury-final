using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation; // 動畫魔法必須加上這一行！

namespace CrypTool.Plugins.TLS_Visualization
{
    public partial class TlsPresentation : UserControl
    {
        private int currentStepIndex = 0;

        // 預先寫好的 TLS 步驟解釋
        private readonly string[] stepHints = new string[]
        {
            "【步驟 1：Client Hello】\n\n客戶端向伺服器發送問候，提供支援的 TLS 版本、加密套件與隨機數。",
            "【步驟 2：Server Hello】\n\n伺服器回覆問候，確認加密套件與版本，並附上伺服器隨機數與憑證。",
            "【步驟 3：Key Exchange】\n\n雙方進行金鑰交換，計算出本次連線的對稱式加密金鑰 (Session Key)。",
            "【步驟 4：Finished】\n\n交握完成！接下來的傳輸就會使用剛才生成的 Session Key 進行加密。"
        };

        public TlsPresentation()
        {
            InitializeComponent();
            UpdateUI(); // 程式一啟動，就先載入第一步的畫面
        }

        // 點擊「上一步」
        private void PrevStepBtn_Click(object sender, RoutedEventArgs e)
        {
            if (currentStepIndex > 0)
            {
                currentStepIndex--;
                UpdateUI();
            }
        }

        // 點擊「下一步」
        private void NextStepBtn_Click(object sender, RoutedEventArgs e)
        {
            if (currentStepIndex < stepHints.Length - 1)
            {
                currentStepIndex++;
                UpdateUI();
            }
        }

        // ========================================================
        // 🚀 讓封包飛行的動畫方法 (放在這裡就對了！)
        // ========================================================
        private void AnimatePacket(double startX, double endX, string packetText, SolidColorBrush color)
        {
            // 1. 設定封包外觀
            PacketIcon.Text = packetText;
            PacketIcon.Foreground = color;
            PacketIcon.Opacity = 1; // 讓封包現身

            // 2. 建立平滑移動動畫
            DoubleAnimation slideAnimation = new DoubleAnimation()
            {
                From = startX,   // 起點
                To = endX,       // 終點
                Duration = TimeSpan.FromSeconds(0.8), // 飛行時間 0.8 秒
                EasingFunction = new QuadraticEase() { EasingMode = EasingMode.EaseOut } // 有煞車的順滑感
            };

            // 3. 執行飛行
            PacketTransform.BeginAnimation(TranslateTransform.XProperty, slideAnimation);
        }

        // 統一在這裡處理畫面更新
        private void UpdateUI()
        {
            // 1. 更新右邊的提示文字與按鈕狀態
            HintTextBlock.Text = stepHints[currentStepIndex];
            PrevStepBtn.IsEnabled = (currentStepIndex > 0);

            if (currentStepIndex == stepHints.Length - 1)
            {
                NextStepBtn.Content = "交握完成";
                NextStepBtn.IsEnabled = false;
                NextStepBtn.Background = Brushes.LightGray;
            }
            else
            {
                NextStepBtn.Content = "下一步";
                NextStepBtn.IsEnabled = true;
                NextStepBtn.ClearValue(Button.BackgroundProperty);
            }

            // 2. 根據步驟呼叫動畫
            switch (currentStepIndex)
            {
                case 0: // 步驟 1: Client Hello
                    VisualMessageText.Text = "Client Hello";
                    VisualMessageText.Foreground = Brushes.Blue;
                    // 封包從左邊 (Client, X=-80) 飛到右邊 (Server, X=80)
                    AnimatePacket(-80, 80, "✉️", Brushes.Blue);
                    break;

                case 1: // 步驟 2: Server Hello
                    VisualMessageText.Text = "Server Hello + 憑證";
                    VisualMessageText.Foreground = Brushes.OrangeRed;
                    // 封包從右邊 (Server, X=80) 飛回左邊 (Client, X=-80)
                    AnimatePacket(80, -80, "📜", Brushes.OrangeRed);
                    break;

                case 2: // 步驟 3: Key Exchange
                    VisualMessageText.Text = "交換金鑰參數";
                    VisualMessageText.Foreground = Brushes.DarkOrchid;
                    // 交換金鑰的特效
                    AnimatePacket(-80, 80, "🔑", Brushes.DarkOrchid);
                    break;

                case 3: // 步驟 4: Finished
                    VisualMessageText.Text = "🔒 安全連線已建立 🔒";
                    VisualMessageText.Foreground = Brushes.Green;
                    PacketIcon.Opacity = 0; // 隱藏封包，因為已經完成連線了
                    break;
            }
        }
    }
}