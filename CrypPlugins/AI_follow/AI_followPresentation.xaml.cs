using System;
using System.Windows;
using System.Windows.Controls;

namespace CrypTool.Plugins.AI_follow
{
    public partial class AI_followPresentation : UserControl
    {
        private readonly AI_follow _plugin;

        public AI_followPresentation(AI_follow plugin)
        {
            InitializeComponent();

            _plugin = plugin
                ?? throw new ArgumentNullException(nameof(plugin));
        }

        // =========================================================
        // 第一輪 AI_try 回答更新
        // =========================================================

        public void SetPreviousAnswer(string answer)
        {
            PreviousAnswerTextBox.Text =
                answer ?? string.Empty;

            ResetInteraction();
        }

        // =========================================================
        // Follow-up AI 回答完成
        // =========================================================

        public void SetFollowupAnswer(
            string question,
            string answer,
            int count)
        {
            // 把這一次的問題與回答加入歷史
            AddFollowupConversation(
                question,
                answer,
                count);

            SubmitStatusText.Text =
                $"已完成第 {count} 次追問。";

            // 清空舊輸入
            FollowupQuestionTextBox.Text =
                string.Empty;

            HideQuestionInput();

            // 已經是最後一次
            if (count >= AI_follow.MaxFollowupCount)
            {
                EndFollowupSessionMax();
            }
        }

        // =========================================================
        // Reset
        // =========================================================

        public void ResetInteraction()
        {
            FeedbackText.Text =
                string.Empty;

            // 一開始還沒有選擇「繼續提問」
            FollowupPanel.Visibility =
                Visibility.Collapsed;

            FollowupQuestionTextBox.Text =
                string.Empty;

            FollowupQuestionTextBox.IsEnabled =
                true;

            FollowupQuestionTextBox.Visibility =
                Visibility.Visible;

            SubmitFollowupButton.IsEnabled =
                true;

            SubmitFollowupButton.Visibility =
                Visibility.Visible;

            SubmitStatusText.Text =
                string.Empty;

            // 舊版回答區先維持隱藏
            FollowupAnswerTextBox.Text =
                string.Empty;

            FollowupAnswerBorder.Visibility =
                Visibility.Collapsed;

            SatisfiedButton.IsEnabled =
                true;

            NotSatisfiedButton.IsEnabled =
                true;

            // 新的一輪 Template 執行時，
            // 清掉之前所有追問紀錄
            ConversationHistoryPanel.Children.Clear();
        }

        // =========================================================
        // 動態加入每一輪問答
        // =========================================================

        public void AddFollowupConversation(
            string question,
            string answer,
            int count)
        {
            StackPanel block =
                new StackPanel
                {
                    Margin =
                        new Thickness(0, 12, 0, 18)
                };

            // ---------- 第幾次追問 ----------

            TextBlock countText =new TextBlock
                {
                    Text = $"第 {count} 次追問",
                    FontWeight = FontWeights.Bold,
                    FontSize = 16,
                    Margin =
                        new Thickness(0, 0, 0, 10)
                };

            // ---------- 使用者問題 ----------

            TextBlock questionTitle =new TextBlock
                {
                    Text = "您的提問：",
                    FontWeight =FontWeights.SemiBold,
                    FontSize = 14,
                    Margin = new Thickness(0, 0, 0, 5)
            };

            block.Children.Add(questionTitle);

            TextBlock questionText =new TextBlock
                {
                    Text = question,
                    TextWrapping = TextWrapping.Wrap,
                    Padding = new Thickness(10),
                    MinHeight = 45
            };

            Border questionBorder = new Border
            {
                Background = System.Windows.Media.Brushes.White,

                BorderBrush =new System.Windows.Media.SolidColorBrush(
                System.Windows.Media.Color.FromRgb(0xCB, 0xD5, 0xE1)),

                BorderThickness =new Thickness(1),
                CornerRadius =new CornerRadius(5),
                Margin =new Thickness(0, 0, 0, 12),
                Child = questionText
            };

            block.Children.Add(questionBorder);




            // ---------- AI 回答 ----------

            TextBlock answerTitle =new TextBlock
                {
                    Text = "AI回應：",
                    FontWeight = FontWeights.SemiBold,
                    Margin = new Thickness(0, 0, 0, 5)
            };

            block.Children.Add(answerTitle);

            TextBlock answerText =new TextBlock
                {
                    Text = answer,
                    TextWrapping =TextWrapping.Wrap,
                    Padding = new Thickness(10)
            };

            Border answerBorder = new Border
            {
                Background =System.Windows.Media.Brushes.White,

                BorderBrush =new System.Windows.Media.SolidColorBrush(
                System.Windows.Media.Color.FromRgb(0xCB, 0xD5, 0xE1)),

                BorderThickness =new Thickness(1),

                CornerRadius = new CornerRadius(5),
                Margin =new Thickness(0, 0, 0, 12),

                Child = answerText
            };

            block.Children.Add(answerBorder);

            // =====================================================
            // 只有前19次回答後才顯示：已了解 / 繼續提問
           
            // 第20次回答後直接結束
            // =====================================================

            if (count < AI_follow.MaxFollowupCount)
            {
                TextBlock decisionText =new TextBlock
                    {
                        Text = "這個回應是否有解決您的問題？",
                        FontWeight =FontWeights.SemiBold,
                    FontSize = 14,
                    Margin = new Thickness(0, 3, 0, 8)
                    };

                StackPanel buttonPanel =new StackPanel
                    {
                        Orientation =Orientation.Horizontal,
                        Margin =new Thickness(0, 0, 0, 8)
                    };

                // =========================
                // 已了解
                // =========================

                Button understoodButton =new Button
                    {
                        Content = "已了解 結束提問",
                        Width = 130,
                        Height = 40,
                        Margin =new Thickness(0, 0, 12, 0),
                        FontSize = 14,
                        FontWeight =FontWeights.SemiBold,

                    };

                understoodButton.Click +=(sender, e) =>
                    {
                        _plugin.SetSatisfied();

                        // 這一組按鈕不能再按
                        DisableDecisionButtons(
                            buttonPanel);

                        EndFollowupSessionUnderstood();
                    };

                // =========================
                // 繼續提問
                // =========================

                Button continueButton =new Button
                    {
                        Content = "繼續提問",
                        Width = 120,
                        Height = 40,
                        FontSize = 14,
                        FontWeight =FontWeights.SemiBold,
                    };

                continueButton.Click +=
                    (sender, e) =>
                    {
                        _plugin.SetNotSatisfied();

                        // 避免上一輪按鈕重複操作
                        DisableDecisionButtons(
                            buttonPanel);

                        SubmitStatusText.Text =
                            $"可以進行第 {count + 1} 次追問。";

                        ShowQuestionInput();
                    };

                buttonPanel.Children.Add(
                    understoodButton);

                buttonPanel.Children.Add(
                    continueButton);

                block.Children.Add(
                    decisionText);

                block.Children.Add(
                    buttonPanel);
            }

            Separator separator =new Separator
                {
                    Margin =new Thickness(0, 10, 0, 5)
                };

            block.Children.Add(separator);

            ConversationHistoryPanel
                .Children
                .Add(block);
        }

        // =========================================================
        // 一開始的「已了解」
        // =========================================================

        private void SatisfiedButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            _plugin.SetSatisfied();

            FeedbackText.Text =
                "已了解，本次 AI 教學說明已完成。";

            FollowupPanel.Visibility =
                Visibility.Collapsed;

            SatisfiedButton.IsEnabled =
                false;

            NotSatisfiedButton.IsEnabled =
                false;
        }

        // =========================================================
        // 一開始的「繼續提問」
        // =========================================================

        private void NotSatisfiedButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            _plugin.SetNotSatisfied();

            FeedbackText.Text =
                "請在下方輸入尚未理解或希望進一步說明的內容。";

            FollowupPanel.Visibility =
                Visibility.Visible;

            // 第一輪問題輸入框顯示
            ShowQuestionInput();

            // 第一組按鈕避免重複按
            SatisfiedButton.IsEnabled =
                false;

            NotSatisfiedButton.IsEnabled =
                false;
        }

        // =========================================================
        // 送出追問
        // =========================================================

        private void SubmitFollowupButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            string question =
                FollowupQuestionTextBox.Text;

            bool submitted =
                _plugin.SubmitFollowupQuestion(
                    question);

            if (!submitted)
            {
                SubmitStatusText.Text =
                    "請先輸入追問內容。";

                return;
            }

            SubmitStatusText.Text =
                "追問已送出，AI 正在產生回答...";

            // 等 AI 回答期間禁止再輸入
            FollowupQuestionTextBox.IsEnabled =
                false;

            SubmitFollowupButton.IsEnabled =
                false;
        }

        // =========================================================
        // 顯示下一個問題輸入框
        // =========================================================

        private void ShowQuestionInput()
        {
            FollowupQuestionTextBox.Text =
                string.Empty;

            int nextCount =
                _plugin.FollowupCount + 1;

            FollowupInputTitle.Text =
                $"請輸入希望 AI 進一步說明的問題（第 {nextCount} 次追問）：";

            // 顯示標題
            FollowupInputTitle.Visibility =
                Visibility.Visible;

            // 顯示輸入框
            FollowupQuestionTextBox.Visibility =
                Visibility.Visible;

            FollowupQuestionTextBox.IsEnabled =
                true;

            // 顯示送出按鈕
            SubmitFollowupButton.Visibility =
                Visibility.Visible;

            SubmitFollowupButton.IsEnabled =
                true;

            FollowupQuestionTextBox.Focus();
        }

        // =========================================================
        // 隱藏問題輸入框
        //
        // AI 回答完成後，先等使用者選：
        // 已了解 / 繼續提問
        // =========================================================

        private void HideQuestionInput()
        {
            FollowupQuestionTextBox.Text =
                string.Empty;

            // 標題一起隱藏
            FollowupInputTitle.Visibility =
                Visibility.Collapsed;

            FollowupQuestionTextBox.Visibility =
                Visibility.Collapsed;

            SubmitFollowupButton.Visibility =
                Visibility.Collapsed;
        }

        // =========================================================
        // 停用某一次回答底下的選擇按鈕
        // =========================================================

        private void DisableDecisionButtons(
            StackPanel panel)
        {
            foreach (UIElement element
                in panel.Children)
            {
                Button button =
                    element as Button;

                if (button != null)
                {
                    button.IsEnabled =
                        false;
                }
            }
        }

        // =========================================================
        // 使用者中途選「已了解」
        // =========================================================

        private void EndFollowupSessionUnderstood()
        {
            HideQuestionInput();

            SubmitStatusText.Text =
                "已了解，本次提問結束。";
        }

        // =========================================================
        // 已完成第 3 次
        // =========================================================

        private void EndFollowupSessionMax()
        {
            HideQuestionInput();

            SubmitStatusText.Text =
                $"本次已完成 {AI_follow.MaxFollowupCount} 次追問。若仍有不清楚之處，可回到 Template 最初的提問框重新提問。";
        }
    }
}