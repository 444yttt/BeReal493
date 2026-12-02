#import "BRRealMojiState.h"

@implementation BRSelectedRealMoji
- (instancetype)initWithData:(NSData *)data expires:(NSDate *)expires {
    if (!data.length || !expires) return nil;
    if ((self = [super init])) {
        _data = [data copy];
        _expires = [expires copy];
    }
    return self;
}
@end

@interface BRRealMojiState ()
@property(nonatomic, strong) BRSelectedRealMoji *active;
@end

@implementation BRRealMojiState
- (void)arm:(BRSelectedRealMoji *)selection {
    @synchronized(self) { self.active = selection; }
}
- (void)clear { [self arm:nil]; }
- (BRSelectedRealMoji *)currentAt:(NSDate *)date {
    @synchronized(self) {
        if (!date) return nil;
        if (self.active && [self.active.expires compare:date] != NSOrderedDescending) {
            self.active = nil;
        }
        return self.active;
    }
}
- (BRSelectedRealMoji *)claimAt:(NSDate *)date {
    @synchronized(self) {
        BRSelectedRealMoji *selection = [self currentAt:date];
        if (selection) self.active = nil;
        return selection;
    }
}
- (BOOL)clearIfCurrent:(BRSelectedRealMoji *)selection {
    @synchronized(self) {
        if (!selection || selection != self.active) return NO;
        self.active = nil;
        return YES;
    }
}
@end
