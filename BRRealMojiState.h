#import <Foundation/Foundation.h>

// An upright JPEG selected for one RealMoji capture. The capture claim retains
// this object, so repeated native file-data reads return the same immutable data.
@interface BRSelectedRealMoji : NSObject
@property(nonatomic, readonly) NSData *data;
@property(nonatomic, readonly) NSDate *expires;
- (instancetype)initWithData:(NSData *)data expires:(NSDate *)expires;
@end

@interface BRRealMojiState : NSObject
- (void)arm:(BRSelectedRealMoji *)selection;
- (void)clear;
- (BRSelectedRealMoji *)currentAt:(NSDate *)date;
// Call only after the capture delegate and callback ABI have been verified.
// Claiming is atomic and removes the selection before asynchronous capture.
- (BRSelectedRealMoji *)claimAt:(NSDate *)date;
// A late completion/cancel may discard only its own still-armed selection.
- (BOOL)clearIfCurrent:(BRSelectedRealMoji *)selection;
@end
