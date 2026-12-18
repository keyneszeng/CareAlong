# 陪诊服务平台 · 用户端微信小程序（UniApp Vue 3）

基于 **UniApp（Vue 3）** 构建的“一核多态”用户端工程，一套代码同时编译为**微信小程序**与 **B 端嵌入 H5**，直接对接 `../backend` 全部已验证 REST API。

## 核心页面与特性

1. **首页分诊（`src/pages/home/index.vue`）**：个人家庭 / 险企 VIP 视图切换、一键**关怀大字版（适老化）**、前置就医指引免责声明、精准分诊匹配三甲与 20 分钟候诊标杆、合作公立三甲医院目录。
2. **家庭代下单（`src/pages/order/create.vue`）**：下单人与就诊人解耦（支持子女远程为父母下单）、PII/PHI 分离提交、统一权益钱包自动识别核销。
3. **透明履约看板（`src/pages/watch/index.vue`）**：6 节点实时 LBS 打卡时间轴、医院地下室**弱网离线凭证缓存兜底**、微信原生 `open-type="share"` 一键转发异地子女围观。
4. **权益与我的（`src/pages/profile/index.vue`）**：专病会籍 / 险企 VIP 权益进度条、历史全病程个案列表与本人加密档案解密查看。

## 运行与导入微信开发者工具

```bash
# 1. 启动后端服务（在项目根目录/backend）
uvicorn app.main:app --host 0.0.0.0 --port 8000

# 2. 编译微信小程序（在 miniapp-user 目录）
npm install
npm run dev:mp-weixin
```

编译产物输出至 `dist/dev/mp-weixin`，在**微信开发者工具**中导入该目录（或直接使用 **HBuilderX** 打开 `miniapp-user` 并在 `src/manifest.json` 中替换为您的真实微信 `appid`）即可真机预览与提审。
