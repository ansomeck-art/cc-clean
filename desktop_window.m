// AppKit owns the window. WebKit only renders the local dashboard and maintenance UI.
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

static NSTextField *Label(NSString *text, CGFloat size, NSFontWeight weight, NSColor *color) {
    NSTextField *v = [NSTextField labelWithString:text];
    v.font = [NSFont systemFontOfSize:size weight:weight];
    v.textColor = color;
    return v;
}

static NSStackView *Stack(NSArray<NSView *> *views, BOOL vertical, CGFloat spacing) {
    NSStackView *v = [NSStackView stackViewWithViews:views];
    v.orientation = vertical ? NSUserInterfaceLayoutOrientationVertical : NSUserInterfaceLayoutOrientationHorizontal;
    v.alignment = vertical ? NSLayoutAttributeLeading : NSLayoutAttributeCenterY;
    v.spacing = spacing;
    return v;
}

static NSView *Spacer(void) {
    NSView *v = [NSView new];
    [v setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
    return v;
}

static NSImageView *Symbol(NSString *name, NSColor *color, CGFloat size) {
    NSImageView *v = [NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:name accessibilityDescription:nil]];
    v.contentTintColor = color;
    v.imageScaling = NSImageScaleProportionallyUpOrDown;
    [v.widthAnchor constraintEqualToConstant:size].active = YES;
    [v.heightAnchor constraintEqualToConstant:size].active = YES;
    return v;
}

@interface RGDesktopWindow : NSObject <NSWindowDelegate, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler>
@property(nonatomic,strong) NSWindow *window;
@property(nonatomic,strong) NSView *body;
@property(nonatomic,strong) NSView *home;
@property(nonatomic,strong) NSSegmentedControl *tabs;
@property(nonatomic,strong) NSButton *check;
@property(nonatomic,strong) NSTextField *timestamp;
@property(nonatomic,strong) NSMutableDictionary<NSString *, NSTextField *> *values;
@property(nonatomic,strong) NSURL *base;
@property(nonatomic,strong) WKWebView *web;
@property(nonatomic,strong) NSString *pending;
@property(nonatomic,strong) NSString *page;
@property(nonatomic,weak) id owner;
@property(nonatomic) BOOL loaded;
@end

@implementation RGDesktopWindow
- (void)pin:(NSView *)child in:(NSView *)parent {
    [parent addSubview:child];
    child.translatesAutoresizingMaskIntoConstraints = NO;
    [NSLayoutConstraint activateConstraints:@[
        [child.leadingAnchor constraintEqualToAnchor:parent.leadingAnchor],
        [child.trailingAnchor constraintEqualToAnchor:parent.trailingAnchor],
        [child.topAnchor constraintEqualToAnchor:parent.topAnchor],
        [child.bottomAnchor constraintEqualToAnchor:parent.bottomAnchor]]];
}

- (NSView *)row:(NSString *)key title:(NSString *)title detail:(NSString *)detail icon:(NSString *)icon {
    NSTextField *state = Label(@"尚未检查", 13, NSFontWeightSemibold, NSColor.secondaryLabelColor);
    self.values[key] = state;
    NSStackView *labels = Stack(@[Label(title,14,NSFontWeightMedium,NSColor.labelColor),
                                Label(detail,12,NSFontWeightRegular,NSColor.secondaryLabelColor)], YES, 4);
    NSStackView *line = Stack(@[Symbol(icon,NSColor.systemBlueColor,22),labels,Spacer(),state],NO,14);
    line.edgeInsets = NSEdgeInsetsMake(8,18,8,18);
    [line.heightAnchor constraintEqualToConstant:60].active = YES;
    return line;
}

- (NSView *)group:(NSArray<NSView *> *)rows {
    NSBox *box = [NSBox new];
    box.boxType = NSBoxCustom;
    box.titlePosition = NSNoTitle;
    box.borderWidth = 1;
    box.borderColor = NSColor.separatorColor;
    box.fillColor = NSColor.controlBackgroundColor;
    box.cornerRadius = 12;
    box.contentViewMargins = NSZeroSize;
    NSStackView *list = Stack(@[], YES, 0);
    for (NSView *row in rows) {
        if (list.arrangedSubviews.count) {
            NSBox *rule = [NSBox new]; rule.boxType = NSBoxSeparator;
            [list addArrangedSubview:rule];
            [rule.widthAnchor constraintEqualToAnchor:list.widthAnchor].active = YES;
        }
        [list addArrangedSubview:row];
        [row.widthAnchor constraintEqualToAnchor:list.widthAnchor].active = YES;
    }
    [self pin:list in:box.contentView];
    return box;
}

- (void)makeHome:(NSString *)version {
    self.home = [NSView new];
    [self pin:self.home in:self.body];
    self.values = [NSMutableDictionary dictionary];
    self.check = [NSButton buttonWithTitle:@"检查读取状态" target:self action:@selector(checkAccess:)];
    self.check.controlSize = NSControlSizeLarge;
    self.check.bezelColor = NSColor.controlAccentColor;
    self.check.toolTip = @"只读检查目录能否打开，不查询浏览记录或获取坐标";
    self.timestamp = Label(@"尚未检查目录",12,NSFontWeightRegular,NSColor.secondaryLabelColor);
    NSStackView *heading = Stack(@[
        Stack(@[Label(@"权限中心",26,NSFontWeightBold,NSColor.labelColor),
                Label(@"查看本机开关与应用数据的可读范围",13,NSFontWeightRegular,NSColor.secondaryLabelColor)],YES,5),
        Spacer(),self.check], NO, 12);
    NSView *system = [self group:@[
        [self row:@"location_services" title:@"系统定位服务" detail:@"仅检查系统总开关，不请求坐标。" icon:@"location"],
        [self row:@"auto_timezone" title:@"根据当前位置自动设置时区" detail:@"与系统定位分开检查。开启时体检扣 30 分。" icon:@"clock"]]];
    NSView *browsers = [self group:@[
        [self row:@"safari" title:@"Safari" detail:@"浏览器资料目录" icon:@"safari"],
        [self row:@"safari_web" title:@"Safari 网站数据" detail:@"分别检查沙盒与本机 WebKit 目录" icon:@"globe"],
        [self row:@"orion" title:@"Orion" detail:@"独立检查默认资料目录" icon:@"folder"]]];
    NSStackView *tools = Stack(@[
        [NSButton buttonWithTitle:@"在访达中显示本程序" target:self action:@selector(reveal:)],
        [NSButton buttonWithTitle:@"打开隐私设置" target:self action:@selector(settings:)],
        Spacer(), Label(version,12,NSFontWeightRegular,NSColor.secondaryLabelColor)],NO,8);
    NSStackView *files = Stack(@[Label(@"浏览器目录",13,NSFontWeightSemibold,NSColor.labelColor),Spacer(),self.timestamp],NO,8);
    NSStackView *content = Stack(@[], YES, 12);
    for (NSView *v in @[heading, Label(@"系统开关",13,NSFontWeightSemibold,NSColor.labelColor),system,
                        files,browsers,Label(@"目录可打开不代表所有文件可读。若读取被拒，可在“隐私与安全性”中核对本程序的权限。",
                        12,NSFontWeightRegular,NSColor.secondaryLabelColor), tools]) {
        [content addArrangedSubview:v];
        if (![v isKindOfClass:NSTextField.class]) [v.widthAnchor constraintEqualToAnchor:content.widthAnchor].active = YES;
    }
    [content setCustomSpacing:22 afterView:heading];
    [content setCustomSpacing:20 afterView:system];
    [self.home addSubview:content];
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [content.centerXAnchor constraintEqualToAnchor:self.home.centerXAnchor].active = YES;
    [content.topAnchor constraintEqualToAnchor:self.home.topAnchor constant:24].active = YES;
    [content.widthAnchor constraintLessThanOrEqualToConstant:850].active = YES;
    NSLayoutConstraint *width = [content.widthAnchor constraintEqualToAnchor:self.home.widthAnchor constant:-64];
    width.priority = 900; width.active = YES;
}

- (void)configureWithURL:(NSString *)base owner:(id)owner version:(NSString *)version {
    NSAssert(NSThread.isMainThread, @"AppKit requires main thread");
    self.base = [NSURL URLWithString:base];
    self.owner = owner;
    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,1100,760)
          styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskResizable
          backing:NSBackingStoreBuffered defer:NO];
    self.window.title = @"Region Guard";
    self.window.releasedWhenClosed = NO;
    self.window.delegate = self;
    self.window.contentMinSize = NSMakeSize(760,668);
    NSRect screen = NSScreen.mainScreen.visibleFrame;
    [self.window setContentSize:NSMakeSize(MIN(1100,screen.size.width-40),MIN(710,screen.size.height-60))];
    [self.window center];
    self.tabs = [NSSegmentedControl segmentedControlWithLabels:@[@"权限中心",@"全面体检",@"本机清理"]
         trackingMode:NSSegmentSwitchTrackingSelectOne target:self action:@selector(changeTab:)];
    self.tabs.controlSize = NSControlSizeLarge;
    for (NSInteger i=0;i<3;i++) [self.tabs setWidth:106 forSegment:i];
    self.tabs.selectedSegment = 0;
    NSView *root = self.window.contentView;
    NSStackView *brand = Stack(@[Symbol(@"shield.lefthalf.filled",NSColor.systemBlueColor,21),
                        Label(@"Region Guard",14,NSFontWeightSemibold,NSColor.labelColor)],NO,7);
    NSBox *rule = [NSBox new]; rule.boxType = NSBoxSeparator;
    self.body = [NSView new];
    for (NSView *v in @[brand,self.tabs,rule,self.body]) {
        [root addSubview:v]; v.translatesAutoresizingMaskIntoConstraints = NO;
    }
    [NSLayoutConstraint activateConstraints:@[
        [brand.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:22],
        [brand.centerYAnchor constraintEqualToAnchor:self.tabs.centerYAnchor],
        [self.tabs.centerXAnchor constraintEqualToAnchor:root.centerXAnchor],
        [self.tabs.topAnchor constraintEqualToAnchor:root.topAnchor constant:12],
        [rule.topAnchor constraintEqualToAnchor:self.tabs.bottomAnchor constant:12],
        [rule.widthAnchor constraintEqualToAnchor:root.widthAnchor],
        [rule.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [self.body.topAnchor constraintEqualToAnchor:rule.bottomAnchor],
        [self.body.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [self.body.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
        [self.body.bottomAnchor constraintEqualToAnchor:root.bottomAnchor]]];
    [self makeHome:version];
}

- (void)checkAccess:(id)sender {
    self.check.enabled = NO;
    self.timestamp.stringValue = @"正在检查…";
    [NSApp sendAction:@selector(refreshAccess:) to:self.owner from:self];
}
- (void)applyReadings:(NSDictionary *)data {
    NSDictionary *labels = @{@"on":@"已开启", @"off":@"已关闭", @"unknown":@"未核实",
        @"readable":@"目录可打开", @"denied":@"读取被拒", @"partial":@"部分可读",
        @"missing":@"未发现目录", @"unchecked":@"尚未检查"};
    for (NSString *key in self.values) {
        NSString *value = data[key];
        if (!value) continue;
        NSTextField *label = self.values[key];
        label.stringValue = labels[value] ?: @"未核实";
        BOOL severe = [value isEqual:@"denied"] || ([key isEqual:@"auto_timezone"] && [value isEqual:@"on"]);
        label.textColor = severe ? NSColor.systemRedColor :
            ([value isEqual:@"readable"] || [value isEqual:@"off"]) ? NSColor.systemGreenColor :
            ([value isEqual:@"unknown"] || [value isEqual:@"partial"] || [value isEqual:@"on"]) ?
             NSColor.systemOrangeColor : NSColor.secondaryLabelColor;
    }
    if (data[@"checked"]) {
        self.timestamp.stringValue = [@"最近检查  " stringByAppendingString:data[@"checked"]];
        self.check.title = @"重新检查";
        self.check.enabled = YES;
    }
}
- (void)settings:(id)sender {
    [NSWorkspace.sharedWorkspace openURL:[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy"]];
}
- (void)reveal:(id)sender {
    [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[NSBundle.mainBundle.bundleURL]];
}
- (void)changeTab:(NSSegmentedControl *)sender {
    if (sender.selectedSegment == 0) {
        [NSApp sendAction:@selector(openPermissions:) to:self.owner from:self];
        return;
    }
    [self showPage:sender.selectedSegment == 1 ? @"scan" : @"cleanup"];
}

- (void)showPage:(NSString *)page {
    NSString *target = page ?: ([self.page isEqual:@"guide"] ? @"scan" : self.page) ?: @"home";
    BOOL guide = [target isEqual:@"guide"];
    self.page = guide ? @"scan" : target;
    BOOL home = [self.page isEqual:@"home"], cleanup = [self.page isEqual:@"cleanup"];
    self.tabs.selectedSegment = guide ? -1 : (home ? 0 : (cleanup ? 2 : 1));
    self.home.hidden = !home;
    NSString *subtitle = guide ? @"自启配置说明" : [self.tabs labelForSegment:self.tabs.selectedSegment];
    self.window.title = [@"Region Guard  ·  " stringByAppendingString:subtitle];
    if (home) self.pending = nil;
    if (!home) {
        if (!self.web) {
            WKWebViewConfiguration *config = [WKWebViewConfiguration new];
            config.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
            [config.userContentController addScriptMessageHandler:self name:@"report"];
            [config.userContentController addScriptMessageHandler:self name:@"section"];
            self.web = [[WKWebView alloc] initWithFrame:NSZeroRect configuration:config];
            self.web.navigationDelegate = self;
            self.web.UIDelegate = self;
            [self pin:self.web in:self.body];
        }
        self.pending = target;
        if (self.loaded) [self route];
        else if (!self.web.loading) [self loadPage];
    }
    self.web.hidden = home;
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    [self.window makeKeyAndOrderFront:nil];
    if (self.window.miniaturized) [self.window deminiaturize:nil];
    if (@available(macOS 14.0,*)) [NSApp activate];
    else [NSApp activateIgnoringOtherApps:YES];
}

- (void)loadPage {
    NSString *fragment = [self.pending isEqual:@"cleanup"] ? @"#cleanupCard" :
                         [self.pending isEqual:@"guide"] ? @"#autostart-guide" : @"";
    NSURL *url = [NSURL URLWithString:[@"?desktop=1" stringByAppendingString:fragment] relativeToURL:self.base];
    [self.web loadRequest:[NSURLRequest requestWithURL:url.absoluteURL]];
}

- (void)route {
    if (!self.pending) return;
    NSString *script = [self.pending isEqual:@"cleanup"] ? @"window.rgSection('cleanup')" :
                       [self.pending isEqual:@"guide"] ? @"window.rgSection('guide')" : @"window.rgSection('scan')";
    self.pending = nil;
    [self.web evaluateJavaScript:script completionHandler:nil];
}
- (BOOL)allowed:(NSURL *)url {
    return [url.scheme isEqual:self.base.scheme] && [url.host isEqual:self.base.host] &&
        [url.port isEqual:self.base.port] && !url.user && !url.password && [url.path isEqual:@"/"];
}
- (void)webView:(WKWebView *)web decidePolicyForNavigationAction:(WKNavigationAction *)action
  decisionHandler:(void (^)(WKNavigationActionPolicy))reply {
    reply(action.targetFrame.isMainFrame && [self allowed:action.request.URL] ?
          WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}
- (void)webView:(WKWebView *)web didFinishNavigation:(WKNavigation *)navigation {
    self.loaded = YES;
    [self route];
}
- (void)webView:(WKWebView *)web didStartProvisionalNavigation:(WKNavigation *)navigation {
    self.loaded = NO;
}
- (void)failedPage {
    self.loaded = NO;
    if (!self.window.isVisible || self.home.hidden == NO || self.window.attachedSheet) return;
    NSAlert *alert = [NSAlert new];
    alert.messageText = @"本地界面暂时不可用";
    alert.informativeText = @"请重新打开相应页面。若上次操作未显示结果，请先核实，勿重复提交。";
    [alert beginSheetModalForWindow:self.window completionHandler:nil];
}
- (void)webView:(WKWebView *)web didFailProvisionalNavigation:(WKNavigation *)nav withError:(NSError *)error {
    if (error.code != NSURLErrorCancelled) [self failedPage];
}
- (void)webView:(WKWebView *)web didFailNavigation:(WKNavigation *)nav withError:(NSError *)error {
    if (error.code != NSURLErrorCancelled) [self failedPage];
}
- (void)webViewWebContentProcessDidTerminate:(WKWebView *)web { [self failedPage]; }
- (void)webView:(WKWebView *)web runJavaScriptConfirmPanelWithMessage:(NSString *)message
   initiatedByFrame:(WKFrameInfo *)frame completionHandler:(void (^)(BOOL))reply {
    if (!frame.isMainFrame || ![self allowed:frame.request.URL] || !self.window.visible || self.window.attachedSheet) {
        reply(NO); return;
    }
    NSAlert *alert = [NSAlert new];
    alert.messageText = message;
    [alert addButtonWithTitle:@"取消"];
    [alert addButtonWithTitle:@"确认"];
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
        reply(result == NSAlertSecondButtonReturn);
    }];
}
- (void)userContentController:(WKUserContentController *)controller didReceiveScriptMessage:(WKScriptMessage *)message {
    if (message.webView != self.web || !message.frameInfo.isMainFrame || ![self allowed:message.frameInfo.request.URL]
        || ![message.body isKindOfClass:NSString.class]) return;
    if ([message.name isEqual:@"section"]) {
        if (!self.home.hidden || ![@[@"scan",@"cleanup"] containsObject:message.body]) return;
        self.page = message.body;
        self.tabs.selectedSegment = [self.page isEqual:@"cleanup"] ? 2 : 1;
        self.window.title = [@"Region Guard  ·  " stringByAppendingString:[self.tabs labelForSegment:self.tabs.selectedSegment]];
        return;
    }
    if (![message.name isEqual:@"report"] || !self.window.visible || self.window.attachedSheet) return;
    NSData *data = [message.body dataUsingEncoding:NSUTF8StringEncoding];
    if (!data.length || data.length > 4*1024*1024) return;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![obj isKindOfClass:NSDictionary.class] || ![obj[@"phase"] isEqual:@"FINAL"] ||
        !obj[@"deductions"] || obj[@"scan_id"] || obj[@"window_id"]) return;
    NSSavePanel *save = [NSSavePanel savePanel];
    save.nameFieldStringValue = @"region-guard-summary.json";
    save.title = @"保存脱敏摘要";
    [save beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse choice) {
        if (choice != NSModalResponseOK) return;
        NSError *error = nil;
        if (![data writeToURL:save.URL options:NSDataWritingAtomic error:&error]) {
            [[NSAlert alertWithError:error] beginSheetModalForWindow:self.window completionHandler:nil];
        }
    }];
}

- (BOOL)windowShouldClose:(NSWindow *)sender {
    [sender orderOut:nil];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    return NO;
}
- (void)dispose {
    [self.web.configuration.userContentController removeScriptMessageHandlerForName:@"report"];
    [self.web.configuration.userContentController removeScriptMessageHandlerForName:@"section"];
    self.web.navigationDelegate = nil;
    self.web.UIDelegate = nil;
    [self.web stopLoading];
    [self.web removeFromSuperview];
    self.window.delegate = nil;
    [self.window close];
    self.web = nil;
}
@end
