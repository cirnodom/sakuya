/// Declares the connection tree and cross-node locators shared by the native fixtures.
///
/// Needs use components as node anchors. Each selected component belongs to
/// the indicated node throughout its lifetime: `DatagramAcceptance` at
/// the root, `PacketNumbers` on a logical path, `PendingProbePings` on a link path,
/// `RecoveryRtt` on a Recovery and `LinkClone` on its same-key LinkEntry.
/// These names in `At`, `Under` or `EachChild` select the node even when
/// the need does not read that component. Keep the anchors on these nodes
/// when changing the layout.
///
/// Bring `kind`, `KeyAddress`, and `v1::driver_declarations::*` into scope.
/// The clock and link-key identifiers name the types supplied by the caller.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_native_layout {
    (
        impl for $q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty;
        parts [$($parts:tt)*];
        $(contributions [$($contributions:tt)*];)?
        scoped { $($scoped:tt)* }
        $(@host $host:tt)?
    ) => {
        $crate::__v1_native_layout! {
            @gen [[] [] [] []];
            impl for $q, $choices, $protocol, $clock, $link_key;
            parts [$($parts)*];
            $(contributions [$($contributions)*];)?
            scoped { $($scoped)* }
            $(@host $host)?
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        impl for $q:ty, $choices:ident, $protocol:ident, $clock:ty, $link_key:ty;
        parts [$($parts:tt)*];
        $(contributions [$($contributions:tt)*];)?
        scoped { $($scoped:tt)* }
        $(@host $host:tt)?
    ) => {
        use $crate::composition::__private::nitori_driver_timer;
        use $crate::share::PathKey;

        fn below_link_path<K, $($g_decl_trail)*>(
            from: &$crate::composition::__private::nitori_driver::structure::KeyRoute<kind::Connection<$choices, $protocol>>,
            below: KeyAddress<kind::LinkPath<$choices, $protocol>, K>,
        ) -> KeyAddress<kind::Connection<$choices, $protocol>, K> {
            let entry = $crate::composition::__private::nitori_driver::driver::child_key_step::<
                kind::Connection<$choices, $protocol>, kind::PathEntry<$choices, $protocol>, _
            >(from).expect("the borrow origin must be below a path entry");
            let path = $crate::composition::__private::nitori_driver::driver::child_key_step::<
                kind::PathEntry<$choices, $protocol>, kind::LogicalPath<$choices, $protocol>, _
            >(entry.below)
                .expect("the borrow origin must be below a logical path");
            let link = $crate::composition::__private::nitori_driver::driver::child_key_step::<
                kind::LogicalPath<$choices, $protocol>, kind::LinkPath<$choices, $protocol>, _
            >(path.below)
                .expect("the borrow origin must be at or below a link path");
            kind::LogicalPath::<$choices, $protocol>::below(
                entry.key.clone(),
                KeyAddress::below::<kind::LinkPath<$choices, $protocol>, _, _>(link.key.clone(), below),
            )
        }

        $crate::__v1_native_layout! {
            @compose [$($host)?] [$choices, $protocol] [$($g_args)*];
            impl<$($g_decl_trail)*> for $q: kind::Connection<$choices, $protocol>, $clock, kind::ConnectionPriority $(, List![$($contributions)*])?;
            parts [$($parts)*];
            views {
                pub RootView for kind::Connection<$choices, $protocol>;
                pub BeforeDrainingView for kind::BeforeDraining<$choices, $protocol>
                    under kind::Connection<$choices, $protocol>;
                pub OpenView for kind::Open<$choices, $protocol>
                    under kind::BeforeDraining<$choices, $protocol>;
                pub HandshakeView for kind::Handshake<$choices, $protocol>
                    under kind::Open<$choices, $protocol>;
                pub EstablishedView for kind::Established<$choices, $protocol>
                    under kind::Open<$choices, $protocol>;
                pub LinkEntryView for kind::LinkEntry<$choices, $protocol>
                    under kind::Connection<$choices, $protocol> key $link_key;
                pub PathEntryView for kind::PathEntry<$choices, $protocol>
                    under kind::Connection<$choices, $protocol> key PathKey<$protocol>;
                pub LogicalPathView for kind::LogicalPath<$choices, $protocol>
                    under kind::PathEntry<$choices, $protocol>;
                pub LinkPathView for kind::LinkPath<$choices, $protocol>
                    under kind::LogicalPath<$choices, $protocol> key $link_key;
                pub RecoveryView for kind::Recovery<$choices, $protocol>
                    under kind::LinkPath<$choices, $protocol>;
                pub PathValidationView for kind::PathValidation<$choices, $protocol>
                    under kind::LinkPath<$choices, $protocol>;
                // Views list the tree in preorder: the retention follows the
                // link paths, and the send side and the local abandonment
                // the logical path's subtree.
                pub RetentionView for kind::Retention<$choices, $protocol>
                    under kind::LogicalPath<$choices, $protocol>;
                pub SendSideView for kind::SendSide<$choices, $protocol>
                    under kind::PathEntry<$choices, $protocol>;
                pub LocalAbandonView for kind::LocalAbandon<$choices, $protocol>
                    under kind::PathEntry<$choices, $protocol>;
            }
            handlers [
                kind::Connection<$choices, $protocol>: kind::Connection<$choices, $protocol>,
                kind::LogicalPath<$choices, $protocol>: kind::LogicalPath<$choices, $protocol>,
                kind::LinkPath<$choices, $protocol>: kind::LinkPath<$choices, $protocol>,
            ];
            locators {
                [LinkClone<<$choices as ConnectionChoices>::Link>]
                    on [kind::LinkEntry<$choices, $protocol>] =>
                    |_, from| kind::link_entry_at::<$choices, $protocol>(from);
                [DatagramAcceptance] on [kind::Connection<$choices, $protocol>] =>
                    |_, _| KeyAddress::<kind::Connection<$choices, $protocol>, kind::Connection<$choices, $protocol>>::here();
                [PathEntryKey<$protocol>] on [kind::PathEntry<$choices, $protocol>] => |_, from| {
                    let entry = $crate::composition::__private::nitori_driver::driver::child_key_step::<
                        kind::Connection<$choices, $protocol>, kind::PathEntry<$choices, $protocol>, _
                    >(from).expect("the borrow origin must be at or below a path entry");
                    KeyAddress::child::<kind::PathEntry<$choices, $protocol>, _>(entry.key.clone())
                };
                [PacketNumbers] on [kind::LogicalPath<$choices, $protocol>] => |_, from| {
                    let entry = $crate::composition::__private::nitori_driver::driver::child_key_step::<
                        kind::Connection<$choices, $protocol>, kind::PathEntry<$choices, $protocol>, _
                    >(from).expect("a logical path belongs to a path entry");
                    kind::LogicalPath::<$choices, $protocol>::at(entry.key.clone())
                };
                [PendingProbePings] on [kind::LinkPath<$choices, $protocol>] =>
                    |_, from| below_link_path::<_ $($g_args_lead)*>(from, KeyAddress::here());
                [RecoveryRtt<RttOf<$choices, $protocol>>] on [kind::Recovery<$choices, $protocol>] =>
                    |_, from| below_link_path::<_ $($g_args_lead)*>(from, KeyAddress::child::<kind::Recovery<$choices, $protocol>, _>(()));
            }
            scoped { $($scoped)* }
        }
    };
    (@compose [] $_choices:tt $_args:tt; $($layout:tt)*) => {
        $crate::composition::__private::nitori_driver::composition! { $($layout)* }
    };
    (@compose [[host]] [$choices:ident, $protocol:ident] [$($g_args:tt)*]; $($layout:tt)*) => {
        use $crate::composition::__private::nitori_driver as __sakuya_nitori_driver;

        $crate::composition::__private::nitori_driver::__composition_with_driver! {
            [__sakuya_nitori_driver] $($layout)*
            service [$crate::v1::packet_service::ServiceOf<$choices,$protocol,PacketOperations $($g_args)*>]
        }
    };
}
