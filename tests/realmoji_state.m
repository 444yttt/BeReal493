#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import "../BRRealMojiState.h"

static void require(BOOL condition, NSString *message) {
    if (!condition) { NSLog(@"FAIL: %@", message); exit(1); }
}

int main(void) {
    @autoreleasepool {
        NSDate *now = [NSDate dateWithTimeIntervalSince1970:1000];
        NSDate *expires = [now dateByAddingTimeInterval:180];
        NSData *jpeg = [@"selected-upright-jpeg" dataUsingEncoding:NSUTF8StringEncoding];
        BRRealMojiState *state = [BRRealMojiState new];
        BRSelectedRealMoji *first = [[BRSelectedRealMoji alloc] initWithData:jpeg expires:expires];
        require(first != nil, @"valid selection accepted");
        require([state claimAt:now] == nil, @"unarmed capture has no replacement");
        [state arm:first];
        require([state currentAt:now] == first, @"peek preserves armed selection identity");
        require([state currentAt:now] == first, @"unrelated route can inspect without claiming");
        BRSelectedRealMoji *claimed = [state claimAt:now];
        require(claimed == first, @"matching capture atomically claims selected image");
        require([state currentAt:now] == nil, @"claim immediately disarms the next capture");
        require([state claimAt:now] == nil, @"second capture cannot claim the same selection");
        require([claimed.data isEqual:jpeg] && [claimed.data isEqual:jpeg], @"repeated native reads retain immutable claimed data");
        require([claimed.data isEqual:jpeg], @"claimed data survives state clear");

        BRSelectedRealMoji *second = [[BRSelectedRealMoji alloc] initWithData:[@"second" dataUsingEncoding:NSUTF8StringEncoding] expires:expires];
        [state arm:second];
        require(![state clearIfCurrent:claimed], @"late old completion cannot discard newly armed image");
        require([state currentAt:now] == second, @"new image survives old completion");
        require(![state clearIfCurrent:nil], @"nil completion cannot clear an armed image");
        require([state clearIfCurrent:second], @"identity-matching cancellation clears current image");
        require([state currentAt:now] == nil, @"matching cancellation leaves state empty");
        require(![state clearIfCurrent:second], @"duplicate cancellation is harmless");

        [state arm:first];
        require([state claimAt:[now dateByAddingTimeInterval:179]] == first, @"selection can be claimed before its deadline");
        require([first.data isEqual:jpeg], @"capture claimed before deadline retains data during asynchronous completion");
        [state arm:first];
        require([state currentAt:expires] == nil, @"deadline is exclusive");
        [state arm:first];
        require([state claimAt:[now dateByAddingTimeInterval:181]] == nil, @"expired selection cannot replace a capture");
        require([state currentAt:now] == nil, @"expired state stays cleared after clock moves back");
        [state arm:first];
        require([state claimAt:nil] == nil, @"missing capture time cannot claim image");
        require([state currentAt:now] == first, @"missing time does not consume an armed image");
        [state clear];
        require([state currentAt:now] == nil, @"explicit clear disarms selection");

        NSMutableData *mutable = [jpeg mutableCopy];
        BRSelectedRealMoji *copied = [[BRSelectedRealMoji alloc] initWithData:mutable expires:expires];
        [mutable setLength:0];
        require([copied.data isEqual:jpeg], @"selection takes an immutable copy of input bytes");
        require([[BRSelectedRealMoji alloc] initWithData:[NSData data] expires:expires] == nil, @"empty image is rejected");
        require([[BRSelectedRealMoji alloc] initWithData:nil expires:expires] == nil, @"missing image is rejected");
        require([[BRSelectedRealMoji alloc] initWithData:jpeg expires:nil] == nil, @"missing expiry is rejected");

        [state arm:first];
        __block NSUInteger winners = 0;
        NSObject *lock = [NSObject new];
        dispatch_apply(32, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(size_t index) {
            BRSelectedRealMoji *candidate = [state claimAt:now];
            if (candidate) {
                @synchronized(lock) { winners += 1; }
                require(candidate == first, @"concurrent winner receives exact selection");
            }
        });
        require(winners == 1, @"concurrent capture requests have exactly one winner");
        puts("RealMoji state tests passed");
    }
    return 0;
}
