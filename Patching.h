#pragma once

#include "Utils.h"
#include "Hooking.h"

/// A patch writes whatever it needs at its address itself, e.g. raw bytes or assembly.
/// It shares everything with a hook, except that it has patch instead of thunk,
/// and pre_patch/post_patch instead of pre_hook/post_hook.
///
/// static void patch(std::uintptr_t address);
template <typename Patch>
concept code_patch = relocated<Patch> && requires(std::uintptr_t address) {
	{
		Patch::patch(address)
	};
};

/// Same as pre_hook, but for a code_patch.
template <typename Patch>
concept pre_patch = requires {
	{
		Patch::pre_patch()
	};
};

/// Same as post_hook, but for a code_patch.
template <typename Patch>
concept post_patch = requires {
	{
		Patch::post_patch()
	};
};

namespace stl
{
	namespace details
	{
		/// Applies the patch to its target.
		template <code_patch Patch>
		void apply_patch()
		{
			const auto address = resolve_address<Patch>();

			if constexpr (signature_hook<Patch>) {
				verify_signature<Patch>(address);
			}

			if constexpr (pre_patch<Patch>) {
				Patch::pre_patch();
			}

			Patch::patch(address);

			if constexpr (post_patch<Patch>) {
				Patch::post_patch();
			}
		}
	}

	/// Installs given patch. Restrictions and delayed installation work the same way as for hooks.
	template <code_patch Patch>
	void install_patch()
	{
		static_assert(!hook<Patch>, "A patch has no thunk, use install_hook for hooks.");
		static_assert(!pre_hook<Patch> && !post_hook<Patch>, "A patch uses pre_patch and post_patch.");

		details::install<Patch, &details::apply_patch<Patch>>();
	}
}
